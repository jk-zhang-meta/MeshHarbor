// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
/**
 * Tab 1 — Sessions Mission Control & Multi-Tab / Split-Pane Workbench.
 *
 * - Left session rail grouped by Device / State / Tag with search, filter pills,
 *   semantic status dots (`● ◐ ○ ✓ ✕`), process pill, duration, carrier RTT, and
 *   hover quick actions (`Peek`, `Inspect`).
 * - Right multi-tab + side-by-side split-pane `@xterm/xterm` workbench powered
 *   by the route-independent `terminalStreamManager`.
 * - Zero-credential transactional Native Terminal Handoff button.
 * - Full contextual error banners (`WriterOccupied`, `QuiescencePending`,
 *   `RequestExpired`, `offline_host`, `zero_local_blob_budget`, `PinQuotaExceeded`,
 *   WebGL `webglcontextlost` DOM fallback) + clean `0`-sessions empty state.
 */
import { useMemo, useState, useSyncExternalStore } from 'react'
import {
  Columns2,
  Info,
  Plus,
  Radio,
  TerminalSquare,
  X,
} from 'lucide-react'
import type {
  NativeTerminalAppOption,
  SshSessionSummary,
  TerminalBannerCode,
} from '@/platform'
import {
  AlertBanner,
  Badge,
  Button,
  Card,
  EmptyState,
  OsIcon,
  SearchInput,
  SegmentedControl,
} from '@/design-system'
import { useI18n } from '@/lib/i18n'
import { cn } from '@/lib/cn'
import { terminalStreamManager } from './engine/terminalStreamManager'
import { TerminalViewport } from './engine/TerminalViewport'

type GroupByMode = 'device' | 'state' | 'tag'
type StateFilterMode = 'all' | 'running' | 'detached' | 'exited'

export interface SessionsWorkbenchProps {
  sessions: SshSessionSummary[]
  nativeApps: NativeTerminalAppOption[]
  activeBanner: { code: TerminalBannerCode; detail?: string } | null
  onDismissBanner: () => void
  onOpenNewSession: () => void
  onOpenSession: (session: SshSessionSummary, opts?: { inSplit?: boolean }) => Promise<void>
  onOpenNativeHandoff: (session: SshSessionSummary) => Promise<void>
  onOpenWriterConflict: (session: SshSessionSummary) => void
  onToggleWatch: (session: SshSessionSummary) => Promise<void>
  onSendSignal: (session: SshSessionSummary, sig: 'INT' | 'TERM' | 'HUP' | 'QUIT') => Promise<void>
  onRequestKill: (session: SshSessionSummary) => void
  onRequestPeek: (session: SshSessionSummary) => Promise<void>
  onOpenInspector: (session: SshSessionSummary) => void
}

function formatDurationCompact(secs: number): string {
  if (secs < 60) return `${secs}s`
  const mins = Math.floor(secs / 60)
  if (mins < 60) return `${mins}m`
  const hrs = Math.floor(mins / 60)
  const rem = mins % 60
  return rem > 0 ? `${hrs}h${rem}m` : `${hrs}h`
}

function semanticStatusGlyph(session: SshSessionSummary): {
  glyph: '●' | '◐' | '○' | '✓' | '✕'
  toneClass: string
  labelEn: string
  labelZh: string
} {
  if (session.connectivity_state === 'offline') {
    return {
      glyph: '○',
      toneClass: 'text-[var(--mh-ink-muted)]',
      labelEn: 'Offline',
      labelZh: '离线',
    }
  }
  if (session.process_state === 'exited') {
    if (session.exit_code === 0) {
      return {
        glyph: '✓',
        toneClass: 'text-[var(--mh-success)]',
        labelEn: 'Exited 0',
        labelZh: '已正常结束',
      }
    }
    return {
      glyph: '✕',
      toneClass: 'text-[var(--mh-error)]',
      labelEn: `Exit ${session.exit_code ?? '?'}`,
      labelZh: `退出 ${session.exit_code ?? '?'}`,
    }
  }
  if (session.process_state === 'lost') {
    return {
      glyph: '✕',
      toneClass: 'text-[var(--mh-error)]',
      labelEn: 'Lost',
      labelZh: '丢失',
    }
  }
  if (session.attachment_state === 'detached' || session.attachment_state === 'quiescing') {
    return {
      glyph: '◐',
      toneClass: 'text-[var(--mh-warning)]',
      labelEn: session.attachment_state === 'quiescing' ? 'Quiescing' : 'Detached',
      labelZh: session.attachment_state === 'quiescing' ? '静默等待中' : '后台运行',
    }
  }
  return {
    glyph: '●',
    toneClass: 'text-[var(--mh-success)]',
    labelEn: 'Live',
    labelZh: '活跃',
  }
}

export function SessionsWorkbench({
  sessions,
  nativeApps,
  activeBanner,
  onDismissBanner,
  onOpenNewSession,
  onOpenSession,
  onOpenNativeHandoff,
  onOpenWriterConflict,
  onToggleWatch,
  onSendSignal,
  onRequestKill,
  onRequestPeek,
  onOpenInspector,
}: SessionsWorkbenchProps) {
  const { tr } = useI18n()
  const workspace = useSyncExternalStore(
    terminalStreamManager.subscribe,
    terminalStreamManager.getSnapshot,
    terminalStreamManager.getSnapshot,
  )

  const [search, setSearch] = useState('')
  const [groupBy, setGroupBy] = useState<GroupByMode>('device')
  const [stateFilter, setStateFilter] = useState<StateFilterMode>('all')

  const sessionMap = useMemo(() => {
    const map = new Map<string, SshSessionSummary>()
    for (const s of sessions) map.set(s.session_id, s)
    return map
  }, [sessions])

  const filteredSessions = useMemo(() => {
    const q = search.trim().toLowerCase()
    return sessions.filter((s) => {
      if (stateFilter === 'running' && s.process_state !== 'running') return false
      if (stateFilter === 'detached' && s.attachment_state !== 'detached') return false
      if (stateFilter === 'exited' && s.process_state !== 'exited' && s.process_state !== 'lost') {
        return false
      }
      if (!q) return true
      const hay = [
        s.name,
        s.short_id,
        s.device_name,
        s.fg_process,
        s.cwd,
        ...s.tags,
      ]
        .filter(Boolean)
        .join(' ')
        .toLowerCase()
      return hay.includes(q)
    })
  }, [sessions, search, stateFilter])

  const groupedSessions = useMemo(() => {
    const groups = new Map<string, SshSessionSummary[]>()
    for (const s of filteredSessions) {
      const keys =
        groupBy === 'device'
          ? [s.device_name]
          : groupBy === 'state'
            ? [
                s.connectivity_state === 'offline'
                  ? tr('离线主机', 'Offline Hosts')
                  : s.process_state === 'running'
                    ? tr('运行中', 'Running')
                    : tr('已结束', 'Exited'),
              ]
            : s.tags.length > 0
              ? [s.tags[0]!]
              : [tr('未分组', 'Untagged')]
      for (const k of keys) {
        const list = groups.get(k) ?? []
        list.push(s)
        groups.set(k, list)
      }
    }
    return Array.from(groups.entries())
  }, [filteredSessions, groupBy, tr])

  const recommendedNativeApp = useMemo(
    () => nativeApps.find((a) => a.recommended) ?? nativeApps[0],
    [nativeApps],
  )
  const nativeAppLabel = recommendedNativeApp?.label ?? 'Native Terminal'

  const activeSession = workspace.activeTabId ? sessionMap.get(workspace.activeTabId) ?? null : null
  const activePane = workspace.activeTabId ? workspace.panes[workspace.activeTabId] ?? null : null
  const splitSession = workspace.splitTabId ? sessionMap.get(workspace.splitTabId) ?? null : null
  const splitPane = workspace.splitTabId ? workspace.panes[workspace.splitTabId] ?? null : null

  const renderBanner = () => {
    if (!activeBanner) return null
    const map: Record<
      TerminalBannerCode,
      { tone: 'error' | 'warning' | 'info'; title: string; body: string }
    > = {
      WriterOccupied: {
        tone: 'warning',
        title: tr('WriterOccupied · 写入控制权被其他设备占用', 'WriterOccupied · Writer seat is held by another client'),
        body:
          activeBanner.detail ||
          tr(
            '可通过「移交 / 接管」发起 3,000ms 平滑 Handoff、强制 Steal，或以只读 Watcher 加入。',
            'Use Handoff / Steal for bounded handover or join as a read-only Watcher.',
          ),
      },
      QuiescencePending: {
        tone: 'warning',
        title: tr('QuiescencePending · 写入静默屏障等待中', 'QuiescencePending · Replacement input fenced'),
        body:
          activeBanner.detail ||
          tr(
            '原写入者的 OS write 系统调用尚未返回（>500ms），新写入输入已严格隔离以防止乱序（Invariant I6）。',
            'Previous writer OS write has not returned (>500ms); replacement input remains strictly fenced (Invariant I6).',
          ),
      },
      RequestExpired: {
        tone: 'error',
        title: tr('RequestExpired · 幂等请求已过淘汰水位', 'RequestExpired · Mutating request past eviction cutoff'),
        body:
          activeBanner.detail ||
          tr(
            '请求时间 <= dedup_evicted_cutoff_unix_ms 或超出 TTL，请发起全新操作重试。',
            'Request issued_at <= dedup_evicted_cutoff_unix_ms or past TTL; issue a fresh operation to retry.',
          ),
      },
      secret_expired: {
        tone: 'error',
        title: tr('secret_expired · 短期加密参数已过期', 'secret_expired · Short-lived encrypted secret expired'),
        body:
          activeBanner.detail ||
          tr(
            '15 分钟加密凭据 TTL 已过，系统已拒绝启动进程；请重新提供参数发起新尝试。',
            '15m encrypted secret TTL expired before spawn; submit fresh secret parameters for a new attempt.',
          ),
      },
      offline_host: {
        tone: 'warning',
        title: tr('offline_host · 目标节点当前离线', 'offline_host · Target node is currently offline'),
        body:
          activeBanner.detail ||
          tr(
            '节点未在线，无法建立实时控制流；历史元数据与录制回放仍可只读查阅。',
            'Host is offline; live control stream unavailable while retained metadata and recordings remain readable.',
          ),
      },
      remote_target_unreachable: {
        tone: 'error',
        title: tr(
          'remote_target_unreachable · 远端目标主机不可达',
          'remote_target_unreachable · Selected remote device is unreachable',
        ),
        body:
          activeBanner.detail ||
          tr(
            '无法通过已认证传输连接到所选远端代理，已拒绝在控制端本机替代执行。',
            'Unable to reach the selected remote agent over authenticated transport; refused local fallback.',
          ),
      },
      remote_target_unsupported: {
        tone: 'error',
        title: tr(
          'remote_target_unsupported · 远端目标不支持该会话操作',
          'remote_target_unsupported · Selected remote device does not support this session operation',
        ),
        body:
          activeBanner.detail ||
          tr(
            '目标代理版本或策略不支持远程持久化终端创建/控制，已拒绝在控制端本机替代执行。',
            'The target agent or policy does not support remote durable session open/control; refused local fallback.',
          ),
      },
      zero_local_blob_budget: {
        tone: 'warning',
        title: tr('zero_local_blob_budget · 该节点禁止本地录制落盘', 'zero_local_blob_budget · Local recording spooling disabled'),
        body:
          activeBanner.detail ||
          tr(
            'isvoro-hk 严格配置 local_recording_blob_budget_bytes = 0，会话正常运行但录制状态保持 unavailable。',
            'isvoro-hk enforces local_recording_blob_budget_bytes = 0; live session runs normally with recording_state = unavailable.',
          ),
      },
      PinQuotaExceeded: {
        tone: 'error',
        title: tr('PinQuotaExceeded · 已达到租户 200 条固定上限', 'PinQuotaExceeded · Tenant 200 pinned-session limit reached'),
        body:
          activeBanner.detail ||
          tr(
            '请先取消部分历史会话的固定状态，再固定当前会话。',
            'Unpin older sessions before pinning additional recordings.',
          ),
      },
      webgl_fallback: {
        tone: 'info',
        title: tr('WebGL 上下文丢失 · 已自动无缝降级为 DOM 渲染器', 'WebGL Context Lost · Seamlessly switched to DOM Renderer'),
        body:
          activeBanner.detail ||
          tr(
            '会话连接、输入与历史缓冲完全未受影响，可随时点击工具栏「重试」恢复 WebGL 加速。',
            'Live stream, input, and scrollback remain completely intact; click Retry anytime to re-enable WebGL.',
          ),
      },
    }
    const spec = map[activeBanner.code]
    return (
      <AlertBanner
        tone={spec.tone}
        testId={`terminal-banner-${activeBanner.code}`}
        title={spec.title}
        action={
          <Button size="xs" variant="ghost" onClick={onDismissBanner}>
            {tr('知道了', 'Dismiss')}
          </Button>
        }
      >
        {spec.body}
      </AlertBanner>
    )
  }

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-3" data-testid="terminal-sessions-workbench">
      {renderBanner()}

      {sessions.length === 0 ? (
        <Card padding="lg">
          <EmptyState
            testId="empty-sessions-state"
            icon={<TerminalSquare className="h-5 w-5" />}
            title={tr('尚无活跃或历史终端会话', 'No active or retained terminal sessions')}
            description={tr(
              '在任意在线主机开启持久化 SSH 会话，即可跨端无缝接管、分屏协作并回放命令分块。',
              'Open a durable SSH session on any online host for cross-device handoff, split panes, and command-block replay.',
            )}
            action={
              <Button
                variant="primary"
                size="sm"
                icon={<Plus className="h-3.5 w-3.5" />}
                onClick={onOpenNewSession}
              >
                {tr('新建会话', 'New Session')}
              </Button>
            }
          />
        </Card>
      ) : (
        <div className="grid min-h-[540px] flex-1 grid-cols-1 gap-3 lg:grid-cols-[264px_minmax(0,1fr)] xl:grid-cols-[296px_minmax(0,1fr)]">
          {/* Left Session Rail */}
          <Card
            padding="none"
            data-testid="sessions-rail"
            className="flex min-h-0 flex-col overflow-hidden"
          >
            <div className="space-y-2 border-b border-[var(--mh-hairline)] p-2.5">
              <SearchInput
                value={search}
                onChange={setSearch}
                onClear={() => setSearch('')}
                placeholder={tr('筛选会话、主机、进程…', 'Filter sessions, hosts, processes…')}
                size="sm"
                testId="sessions-rail-search"
              />

              <div className="flex items-center justify-between gap-1.5">
                <SegmentedControl
                  value={groupBy}
                  onChange={setGroupBy}
                  size="sm"
                  ariaLabel={tr('分组方式', 'Group sessions by')}
                  options={[
                    { value: 'device', label: tr('设备', 'Device') },
                    { value: 'state', label: tr('状态', 'State') },
                    { value: 'tag', label: tr('标签', 'Tag') },
                  ]}
                />
                <Badge tone="neutral" size="xs" mono>
                  {filteredSessions.length}
                </Badge>
              </div>

              <div className="flex flex-wrap items-center gap-1">
                {(
                  [
                    ['all', tr('全部', 'All')],
                    ['running', tr('运行', 'Running')],
                    ['detached', tr('后台', 'Detached')],
                    ['exited', tr('结束', 'Exited')],
                  ] as const
                ).map(([key, label]) => (
                  <button
                    key={key}
                    type="button"
                    data-testid={`session-filter-${key}`}
                    onClick={() => setStateFilter(key)}
                    className={cn(
                      'rounded-full px-2 py-[2px] text-[11px] font-medium transition-colors',
                      stateFilter === key
                        ? 'bg-[var(--mh-tonal-primary)] text-[var(--mh-primary-ink)]'
                        : 'bg-[var(--mh-tonal-neutral)] text-[var(--mh-ink-secondary)] hover:text-[var(--mh-ink)]',
                    )}
                  >
                    {label}
                  </button>
                ))}
              </div>
            </div>

            <div className="flex-1 space-y-3 overflow-y-auto p-2 mh-scroll">
              {groupedSessions.length === 0 ? (
                <div className="px-2 py-8 text-center text-[12px] text-[var(--mh-ink-muted)]">
                  {tr('无匹配会话', 'No matching sessions')}
                </div>
              ) : (
                groupedSessions.map(([groupLabel, items]) => (
                  <div key={groupLabel} className="space-y-1">
                    <div className="flex items-center justify-between px-1.5 text-[10.5px] font-semibold uppercase tracking-[0.04em] text-[var(--mh-ink-muted)]">
                      <span className="truncate">{groupLabel}</span>
                      <span className="mh-mono">{items.length}</span>
                    </div>
                    {items.map((sess) => {
                      const st = semanticStatusGlyph(sess)
                      const isActive = workspace.activeTabId === sess.session_id
                      const isSplit = workspace.splitTabId === sess.session_id
                      const isLiveTab = Boolean(workspace.panes[sess.session_id])

                      return (
                        <div
                          key={sess.session_id}
                          role="button"
                          tabIndex={0}
                          data-testid={`session-item-${sess.short_id}`}
                          onClick={() => void onOpenSession(sess)}
                          onKeyDown={(e) => {
                            if (e.key === 'Enter' || e.key === ' ') {
                              e.preventDefault()
                              void onOpenSession(sess)
                            }
                          }}
                          className={cn(
                            'group rounded-[9px] border px-2.5 py-2 transition-colors',
                            isActive || isSplit
                              ? 'border-[var(--mh-primary)]/45 bg-[var(--mh-tonal-primary)]/55'
                              : 'border-transparent hover:border-[var(--mh-hairline)] hover:bg-[var(--mh-surface-hover)]',
                          )}
                        >
                          <div className="flex items-center justify-between gap-1.5">
                            <div className="flex min-w-0 items-center gap-1.5">
                              <span
                                className={cn('text-[11px] leading-none', st.toneClass)}
                                title={tr(st.labelZh, st.labelEn)}
                                aria-hidden="true"
                              >
                                {st.glyph}
                              </span>
                              <span className="truncate text-[12.5px] font-semibold text-[var(--mh-ink)]">
                                {sess.name || sess.short_id}
                              </span>
                            </div>
                            <div className="flex shrink-0 items-center gap-1">
                              {isLiveTab && (
                                <Badge tone="primary" size="xs">
                                  {isSplit ? tr('分屏', 'Split') : tr('已打开', 'Open')}
                                </Badge>
                              )}
                              <span className="mh-mono text-[10.5px] text-[var(--mh-ink-muted)]">
                                {formatDurationCompact(sess.duration_secs)}
                              </span>
                            </div>
                          </div>

                          <div className="mt-1 flex items-center justify-between gap-1.5 text-[11px] text-[var(--mh-ink-muted)]">
                            <span className="flex min-w-0 items-center gap-1">
                              <OsIcon os={sess.device_os} size={12} className="shrink-0" />
                              <span className="truncate">{sess.device_name}</span>
                            </span>
                            <span className="shrink-0 mh-mono text-[10.5px]">
                              {sess.carrier_kind === 'offline'
                                ? tr('离线', 'Offline')
                                : `${sess.carrier_kind === 'direct' ? 'Direct' : 'Relay'} ${sess.carrier_rtt_ms ?? '—'}ms`}
                            </span>
                          </div>

                          <div className="mt-1.5 flex items-center justify-between gap-1">
                            <span className="max-w-[140px] truncate rounded-[5px] bg-[var(--mh-tonal-neutral)] px-1.5 py-[1px] text-[10.5px] text-[var(--mh-ink-secondary)] mh-mono">
                              {sess.fg_process || (sess.exit_code !== null ? `exit ${sess.exit_code}` : 'shell')}
                            </span>

                            <div
                              className="flex items-center gap-0.5 opacity-85 transition-opacity group-hover:opacity-100"
                              onClick={(e) => e.stopPropagation()}
                            >
                              <button
                                type="button"
                                title={tr('分屏打开', 'Open in Split Pane')}
                                data-testid={`session-split-${sess.short_id}`}
                                onClick={() => void onOpenSession(sess, { inSplit: true })}
                                className="flex h-6 w-6 items-center justify-center rounded-[5px] text-[var(--mh-ink-muted)] hover:bg-[var(--mh-tonal-neutral)] hover:text-[var(--mh-ink)]"
                              >
                                <Columns2 className="h-3 w-3" />
                              </button>
                              <button
                                type="button"
                                title={tr('按需快照预览 (Peek)', 'On-Demand Peek')}
                                data-testid={`session-peek-${sess.short_id}`}
                                onClick={() => void onRequestPeek(sess)}
                                className="flex h-6 w-6 items-center justify-center rounded-[5px] text-[var(--mh-ink-muted)] hover:bg-[var(--mh-tonal-neutral)] hover:text-[var(--mh-ink)]"
                              >
                                <Radio className="h-3 w-3" />
                              </button>
                              <button
                                type="button"
                                title={tr('会话详情', 'Inspect Session')}
                                data-testid={`session-inspect-${sess.short_id}`}
                                onClick={() => onOpenInspector(sess)}
                                className="flex h-6 w-6 items-center justify-center rounded-[5px] text-[var(--mh-ink-muted)] hover:bg-[var(--mh-tonal-neutral)] hover:text-[var(--mh-ink)]"
                              >
                                <Info className="h-3 w-3" />
                              </button>
                            </div>
                          </div>
                        </div>
                      )
                    })}
                  </div>
                ))
              )}
            </div>
          </Card>

          {/* Right Multi-Tab + Split-Pane Workbench */}
          <div className="flex min-h-0 min-w-0 flex-col gap-2">
            {/* Native DOM Tab Bar */}
            <div
              data-testid="terminal-tab-bar"
              className="flex items-center gap-1.5 overflow-x-auto rounded-[10px] border border-[var(--mh-hairline)] bg-[var(--mh-surface)] px-2 py-1.5 mh-scroll"
            >
              {workspace.openTabIds.map((tabId) => {
                const pane = workspace.panes[tabId]
                const sess = sessionMap.get(tabId)
                if (!pane || !sess) return null
                const isActive = workspace.activeTabId === tabId
                const isSplit = workspace.splitTabId === tabId
                return (
                  <div
                    key={tabId}
                    data-testid={`terminal-tab-${sess.short_id}`}
                    data-active={isActive ? 'true' : 'false'}
                    className={cn(
                      'inline-flex max-w-[200px] shrink-0 items-center gap-1.5 rounded-[7px] px-2.5 py-1 text-[12px] transition-colors',
                      isActive
                        ? 'bg-[var(--mh-tonal-primary)] font-semibold text-[var(--mh-primary-ink)]'
                        : isSplit
                          ? 'bg-[var(--mh-tonal-success)] font-medium text-[var(--mh-success-ink)]'
                          : 'text-[var(--mh-ink-secondary)] hover:bg-[var(--mh-tonal-neutral)]',
                    )}
                  >
                      <button
                        type="button"
                        onClick={() => terminalStreamManager.setActiveTab(tabId)}
                        className="flex min-w-0 items-center gap-1.5"
                      >
                      <span
                        className={cn(
                          'h-1.5 w-1.5 shrink-0 rounded-full',
                          pane.connected ? 'bg-[var(--mh-success)]' : 'bg-[var(--mh-ink-muted)]',
                        )}
                      />
                      <span className="truncate">{sess.name || sess.short_id}</span>
                    </button>
                    <button
                      type="button"
                      aria-label={tr('关闭标签', 'Close tab')}
                      onClick={() => terminalStreamManager.closeTab(tabId)}
                      className="rounded p-0.5 text-[var(--mh-ink-muted)] hover:bg-black/10 hover:text-[var(--mh-ink)]"
                    >
                      <X className="h-3 w-3" />
                    </button>
                  </div>
                )
              })}

              <button
                type="button"
                data-testid="terminal-tab-add"
                onClick={onOpenNewSession}
                title={tr('新建终端标签', 'New terminal session')}
                className="inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-[7px] text-[var(--mh-ink-muted)] hover:bg-[var(--mh-tonal-neutral)] hover:text-[var(--mh-ink)]"
              >
                <Plus className="h-3.5 w-3.5" />
              </button>

              <div className="ml-auto flex shrink-0 items-center gap-1.5 pl-2 text-[11px] text-[var(--mh-ink-muted)] mh-mono">
                <span data-testid="terminal-webgl-pool-count">
                  WebGL: {workspace.activeWebglContexts}/2
                </span>
                <span>·</span>
                <span data-testid="terminal-epoch-badge">epoch #{workspace.accountEpoch}</span>
              </div>
            </div>

            {/* Active Primary + Optional Side-by-Side Split Viewport */}
            {activeSession && activePane ? (
              <div
                className={cn(
                  'grid min-h-0 flex-1 gap-2.5',
                  splitSession && splitPane ? 'grid-cols-1 xl:grid-cols-2' : 'grid-cols-1',
                )}
              >
                <TerminalViewport
                  session={activeSession}
                  pane={activePane}
                  isSplitPane={Boolean(splitSession && splitPane)}
                  nativeAppLabel={nativeAppLabel}
                  onOpenNativeHandoff={() => void onOpenNativeHandoff(activeSession)}
                  onRequestWriterConflict={() => onOpenWriterConflict(activeSession)}
                  onToggleWatch={() => void onToggleWatch(activeSession)}
                  onSendSignal={(sig) => void onSendSignal(activeSession, sig)}
                  onRequestKill={() => onRequestKill(activeSession)}
                  onRequestPeek={() => void onRequestPeek(activeSession)}
                  onOpenInspector={() => onOpenInspector(activeSession)}
                  onToggleSplit={() => {
                    if (workspace.splitTabId) {
                      terminalStreamManager.setSplitTab(null)
                    } else {
                      const candidate = sessions.find(
                        (s) => s.session_id !== activeSession.session_id,
                      )
                      if (candidate) {
                        void onOpenSession(candidate, { inSplit: true })
                      }
                    }
                  }}
                />

                {splitSession && splitPane && (
                  <TerminalViewport
                    session={splitSession}
                    pane={splitPane}
                    isSplitPane
                    nativeAppLabel={nativeAppLabel}
                    onOpenNativeHandoff={() => void onOpenNativeHandoff(splitSession)}
                    onRequestWriterConflict={() => onOpenWriterConflict(splitSession)}
                    onToggleWatch={() => void onToggleWatch(splitSession)}
                    onSendSignal={(sig) => void onSendSignal(splitSession, sig)}
                    onRequestKill={() => onRequestKill(splitSession)}
                    onRequestPeek={() => void onRequestPeek(splitSession)}
                    onOpenInspector={() => onOpenInspector(splitSession)}
                    onClosePane={() => terminalStreamManager.setSplitTab(null)}
                  />
                )}
              </div>
            ) : (
              <Card className="flex flex-1 items-center justify-center">
                <EmptyState
                  icon={<TerminalSquare className="h-5 w-5" />}
                  title={tr('选择左侧会话或新建终端', 'Select a session or open a new terminal')}
                  description={tr(
                    '切换页面（设备 / VPN / GPU）不会中断当前打开的终端标签与滚动缓冲。',
                    'Navigating to Devices, VPN, or GPU keeps all open tabs and live scrollback connected.',
                  )}
                  action={
                    <div className="flex items-center gap-2">
                      {sessions[0] && (
                        <Button
                          size="sm"
                          variant="primary"
                          onClick={() => void onOpenSession(sessions[0]!)}
                        >
                          {tr(`连接 ${sessions[0].name || sessions[0].short_id}`, `Attach ${sessions[0].name || sessions[0].short_id}`)}
                        </Button>
                      )}
                      <Button size="sm" variant="secondary" onClick={onOpenNewSession}>
                        {tr('新建会话', 'New Session')}
                      </Button>
                    </div>
                  }
                />
              </Card>
            )}
          </div>
        </div>
      )}
    </div>
  )
}
