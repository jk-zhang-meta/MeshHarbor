// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
/**
 * Tab 3 — Recordings & Two-Tier Search + Teleport-Style `@xterm/xterm` Replay Player.
 *
 * - Global Two-Tier Search bar with explicit Coverage Footer
 *   (`searched / offline / timed_out / truncated`, `elapsed_ms`).
 * - Recordings catalog with Pin/Delete/Export and explicit `zero_local_blob_budget` status.
 * - Teleport-style Replay Player powered by `@xterm/xterm` strictly gated through
 *   `sanitizeReplayOutput()` (zero OSC 52 / DA / DSR / window ops / BEL / graphics),
 *   OSC 133 Command Block chapter jump markers, `0.5×–8×` speed scrubber,
 *   plain-text log toggle, and Export `.cast`/`.mhrec` modal trigger.
 */
import { useEffect, useMemo, useRef, useState } from 'react'
import { Terminal } from '@xterm/xterm'
import { FitAddon } from '@xterm/addon-fit'
import {
  Download,
  FileText,
  Film,
  Pause,
  Pin,
  Play,
  RotateCcw,
  Search,
  ShieldCheck,
  Trash2,
} from 'lucide-react'
import type {
  ReplaySessionBundle,
  SshSessionSummary,
  TwoTierSearchResponse,
} from '@/platform'
import {
  AlertBanner,
  Badge,
  Button,
  Card,
  EmptyState,
  OsIcon,
  SearchInput,
} from '@/design-system'
import { formatBytes } from '@/lib/format'
import { useI18n } from '@/lib/i18n'
import { cn } from '@/lib/cn'
import { IncrementalReplaySanitizer, stripAnsiToPlainText } from './engine/replaySanitizer'
import { SEQUOIA_DARK_XTERM_THEME } from './engine/terminalStreamManager'

export interface RecordingsSearchTabProps {
  sessions: SshSessionSummary[]
  selectedReplay: ReplaySessionBundle | null
  searchResult: TwoTierSearchResponse | null
  searchLoading: boolean
  onSelectRecording: (sessionId: string) => Promise<void>
  onRunSearch: (query: string) => Promise<void>
  onTogglePin: (session: SshSessionSummary) => Promise<void>
  onDeleteRecording: (session: SshSessionSummary) => Promise<void>
  onOpenExportModal: (session: SshSessionSummary) => void
}

const SPEED_OPTIONS = [0.5, 1, 2, 4, 8] as const

export function RecordingsSearchTab({
  sessions,
  selectedReplay,
  searchResult,
  searchLoading,
  onSelectRecording,
  onRunSearch,
  onTogglePin,
  onDeleteRecording,
  onOpenExportModal,
}: RecordingsSearchTabProps) {
  const { tr } = useI18n()
  const [query, setQuery] = useState('nvidia-smi')
  const [pinnedOnly, setPinnedOnly] = useState(false)
  const [plainTextMode, setPlainTextMode] = useState(false)
  const [speed, setSpeed] = useState<number>(1)
  const [playing, setPlaying] = useState(false)
  const [cursorMs, setCursorMs] = useState(0)

  const xtermHostRef = useRef<HTMLDivElement>(null)
  const xtermRef = useRef<Terminal | null>(null)
  const fitRef = useRef<FitAddon | null>(null)
  const pendingSeekMsRef = useRef<number | null>(null)

  const filteredRecordings = useMemo(
    () => sessions.filter((s) => !pinnedOnly || s.pinned),
    [sessions, pinnedOnly],
  )

  const totalDurationMs = useMemo(() => {
    if (!selectedReplay) return 0
    const maxEv = selectedReplay.events.reduce((m, e) => Math.max(m, e.offset_ms), 0)
    return Math.max(selectedReplay.manifest.duration_ms || 0, maxEv, 1000)
  }, [selectedReplay])

  // Sanitize replay events sequentially through a single stateful incremental
  // sanitizer (Board C P1 #15 & P2 #4) honoring keyframes, resizes, and compaction gaps!
  const sanitizedBundle = useMemo(() => {
    if (!selectedReplay) {
      return { events: [], totalStripped: 0, strippedKinds: [] as string[] }
    }
    let totalStripped = 0
    const kinds = new Set<string>()
    const sanitizer = new IncrementalReplaySanitizer()
    const events = selectedReplay.events.map((ev) => {
      if (ev.kind === 'resize') {
        return { ...ev, sanitizedData: '' }
      }
      if (ev.kind === 'compaction_gap') {
        const dropped = ev.gap_dropped_bytes ?? 0
        const msg = ev.data || `compaction gap (${dropped} bytes omitted)`
        return { ...ev, sanitizedData: `\r\n\x1b[2m[meshharbor: ${msg}]\x1b[0m\r\n` }
      }
      if (ev.kind === 'keyframe') {
        sanitizer.reset()
        const res = sanitizer.push(ev.data)
        const fin = sanitizer.flush()
        totalStripped += res.strippedCount + fin.strippedCount
        for (const k of [...res.strippedKinds, ...fin.strippedKinds]) kinds.add(k)
        return { ...ev, sanitizedData: `\x1bc${res.sanitized}${fin.sanitized}` }
      }
      const res = sanitizer.push(ev.data)
      totalStripped += res.strippedCount
      for (const k of res.strippedKinds) kinds.add(k)
      return { ...ev, sanitizedData: res.sanitized }
    })
    const tail = sanitizer.flush()
    totalStripped += tail.strippedCount
    for (const k of tail.strippedKinds) kinds.add(k)
    if (tail.sanitized && events.length > 0) {
      events[events.length - 1] = {
        ...events[events.length - 1]!,
        sanitizedData: events[events.length - 1]!.sanitizedData + tail.sanitized,
      }
    }
    return {
      events,
      totalStripped,
      strippedKinds: Array.from(kinds),
    }
  }, [selectedReplay])

  // Initialize / dispose replay xterm instance cleanly.
  useEffect(() => {
    if (plainTextMode) return
    const host = xtermHostRef.current
    if (!host) return

    const term = new Terminal({
      cols: 110,
      rows: 22,
      disableStdin: true,
      cursorBlink: false,
      fontFamily: "var(--mh-font-mono), 'SF Mono', Menlo, Consolas, monospace",
      fontSize: 12.5,
      lineHeight: 1.32,
      theme: SEQUOIA_DARK_XTERM_THEME,
    })
    const fit = new FitAddon()
    term.loadAddon(fit)
    try {
      term.open(host)
      if (host.clientWidth > 0 && host.clientHeight > 0) fit.fit()
    } catch {
      /* jsdom canvas fallback */
    }
    xtermRef.current = term
    fitRef.current = fit

    return () => {
      try {
        term.dispose()
      } catch {
        /* ignore */
      }
      xtermRef.current = null
      fitRef.current = null
    }
  }, [plainTextMode, selectedReplay?.session.session_id])

  // Reset timeline to pending search-hit seek target (if any) or full preview when selecting a recording (Board C P1 #15).
  useEffect(() => {
    if (!selectedReplay) return
    setPlaying(false)
    if (pendingSeekMsRef.current !== null) {
      const target = Math.max(0, Math.min(totalDurationMs, pendingSeekMsRef.current))
      pendingSeekMsRef.current = null
      setCursorMs(target)
    } else {
      setCursorMs(totalDurationMs)
    }
  }, [selectedReplay?.session.session_id, totalDurationMs])

  // Reconstruct sanitized output & latest geometry up to `cursorMs`, jumping from the latest keyframe <= cursorMs!
  const reconstructedFrame = useMemo(() => {
    const upTo = sanitizedBundle.events.filter((e) => e.offset_ms <= cursorMs)
    let startIdx = 0
    let cols = selectedReplay?.manifest.cols || 110
    let rows = selectedReplay?.manifest.rows || 22
    for (let i = 0; i < upTo.length; i += 1) {
      const ev = upTo[i]!
      if (ev.kind === 'resize' && ev.cols && ev.rows) {
        cols = Math.max(20, Math.min(512, ev.cols))
        rows = Math.max(6, Math.min(256, ev.rows))
      }
      if (ev.kind === 'keyframe') {
        startIdx = i
      }
    }
    const text = upTo
      .slice(startIdx)
      .map((e) => e.sanitizedData)
      .join('')
    return { text, cols, rows }
  }, [sanitizedBundle.events, cursorMs, selectedReplay?.manifest.cols, selectedReplay?.manifest.rows])

  const renderedSanitizedOutput = reconstructedFrame.text

  useEffect(() => {
    const term = xtermRef.current
    if (!term || plainTextMode) return
    if (reconstructedFrame.cols > 0 && reconstructedFrame.rows > 0) {
      try {
        term.resize(reconstructedFrame.cols, reconstructedFrame.rows)
      } catch {
        /* ignore resize errors in headless DOM */
      }
    }
    term.reset()
    if (renderedSanitizedOutput) {
      term.write(renderedSanitizedOutput)
    }
  }, [renderedSanitizedOutput, reconstructedFrame.cols, reconstructedFrame.rows, plainTextMode])

  // Playback timer respecting `0.5x–8x` speed.
  useEffect(() => {
    if (!playing) return
    const timer = window.setInterval(() => {
      setCursorMs((prev) => {
        const next = prev + Math.round(120 * speed)
        if (next >= totalDurationMs) {
          setPlaying(false)
          return totalDurationMs
        }
        return next
      })
    }, 120)
    return () => window.clearInterval(timer)
  }, [playing, speed, totalDurationMs])

  const plainTextLog = useMemo(
    () => stripAnsiToPlainText(renderedSanitizedOutput),
    [renderedSanitizedOutput],
  )

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-3" data-testid="terminal-recordings-tab">
      {/* Global Two-Tier Search Bar + Coverage Footer */}
      <Card padding="sm" data-testid="two-tier-search-card" className="space-y-2.5">
        <form
          onSubmit={(e) => {
            e.preventDefault()
            void onRunSearch(query)
          }}
          className="flex flex-wrap items-center gap-2"
        >
          <div className="min-w-0 flex-1">
            <SearchInput
              value={query}
              onChange={setQuery}
              onClear={() => setQuery('')}
              placeholder={tr(
                '全局两级搜索：命令历史、主机元数据（Tier 1 PG）与加密录制全文（Tier 2 网格扇出）…',
                'Two-tier search: command metadata (Tier 1 PG) + distributed recording scan (Tier 2 mesh fanout)…',
              )}
              testId="global-search-input"
            />
          </div>
          <Button
            type="submit"
            variant="primary"
            size="sm"
            loading={searchLoading}
            icon={<Search className="h-3.5 w-3.5" />}
            data-testid="global-search-submit"
          >
            {tr('两级检索', 'Search')}
          </Button>
        </form>

        {searchResult && (
          <div className="space-y-2">
            {searchResult.hits.length === 0 ? (
              <div
                data-testid="empty-search-hits"
                className="rounded-[9px] border border-[var(--mh-hairline)] bg-[var(--mh-surface-subtle)] px-3 py-4 text-center text-[12px] text-[var(--mh-ink-muted)]"
              >
                {tr(
                  `未找到与「${searchResult.query}」匹配的命令或录制输出。`,
                  `No commands or recording output matched "${searchResult.query}".`,
                )}
              </div>
            ) : (
              <div
                data-testid="search-hits-list"
                className="max-h-[168px] divide-y divide-[var(--mh-hairline-subtle)] overflow-y-auto rounded-[9px] border border-[var(--mh-hairline)] mh-scroll"
              >
                {searchResult.hits.map((hit) => (
                  <button
                    key={hit.hit_id}
                    type="button"
                    data-testid={`search-hit-${hit.hit_id}`}
                    onClick={async () => {
                      const seekMs = Math.max(0, hit.replay_offset_ms)
                      pendingSeekMsRef.current = seekMs
                      if (selectedReplay?.session.session_id === hit.session_id) {
                        pendingSeekMsRef.current = null
                        setPlaying(false)
                        setCursorMs(Math.min(totalDurationMs, seekMs))
                        return
                      }
                      await onSelectRecording(hit.session_id)
                    }}
                    className="flex w-full items-center justify-between gap-2 px-3 py-2 text-left text-[12px] transition-colors hover:bg-[var(--mh-surface-hover)]"
                  >
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-1.5">
                        <Badge tone={hit.tier === 'metadata' ? 'primary' : 'success'} size="xs">
                          {hit.tier === 'metadata' ? 'Tier 1 · PG' : 'Tier 2 · Mesh'}
                        </Badge>
                        <span className="font-semibold text-[var(--mh-ink)]">{hit.device_name}</span>
                        {hit.session_name && (
                          <span className="truncate text-[var(--mh-ink-muted)]">
                            {hit.session_name}
                          </span>
                        )}
                      </div>
                      <div className="mt-0.5 truncate mh-mono text-[11.5px] text-[var(--mh-ink-secondary)]">
                        {hit.line_excerpt}
                      </div>
                    </div>
                    <span className="shrink-0 mh-mono text-[11px] text-[var(--mh-ink-muted)]">
                      @{(hit.replay_offset_ms / 1000).toFixed(1)}s
                    </span>
                  </button>
                ))}
              </div>
            )}

            {/* Explicit Coverage Footer */}
            <div
              data-testid="search-coverage-footer"
              className="flex flex-wrap items-center justify-between gap-2 rounded-[8px] bg-[var(--mh-surface-subtle)] px-3 py-1.5 text-[11px] text-[var(--mh-ink-secondary)] mh-mono"
            >
              <div className="flex flex-wrap items-center gap-3">
                <span>searched={searchResult.coverage.searched_nodes}</span>
                <span>offline={searchResult.coverage.offline_nodes}</span>
                <span>timed_out={searchResult.coverage.timed_out_nodes}</span>
                <span>truncated={String(searchResult.coverage.truncated)}</span>
              </div>
              <span>elapsed={searchResult.coverage.elapsed_ms} ms</span>
            </div>
          </div>
        )}
      </Card>

      {/* Recordings List + Teleport-Style Replay Player */}
      {sessions.length === 0 ? (
        <Card>
          <EmptyState
            testId="empty-recordings-state"
            icon={<Film className="h-5 w-5" />}
            title={tr('暂无会话录制记录', 'No session recordings available')}
            description={tr(
              '开启任意非零录制预算主机的终端会话后，可在此逐章回放命令并导出 .cast / .mhrec 归档。',
              'Start a session on any recording-enabled host to scrub command chapters and export .cast / .mhrec archives.',
            )}
          />
        </Card>
      ) : (
        <div className="grid min-h-[400px] flex-1 grid-cols-1 gap-3 lg:grid-cols-[288px_minmax(0,1fr)]">
          {/* Left: Recordings Catalog */}
          <Card padding="none" className="flex min-h-0 flex-col overflow-hidden">
            <div className="flex items-center justify-between border-b border-[var(--mh-hairline)] px-3 py-2">
              <span className="text-[12.5px] font-semibold text-[var(--mh-ink)]">
                {tr('录制清单', 'Recordings')}
              </span>
              <button
                type="button"
                onClick={() => setPinnedOnly((p) => !p)}
                className={cn(
                  'inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[11px] font-medium',
                  pinnedOnly
                    ? 'bg-[var(--mh-tonal-primary)] text-[var(--mh-primary-ink)]'
                    : 'bg-[var(--mh-tonal-neutral)] text-[var(--mh-ink-secondary)]',
                )}
              >
                <Pin className="h-3 w-3" />
                {tr('仅看已固定', 'Pinned')}
              </button>
            </div>

            <div className="flex-1 divide-y divide-[var(--mh-hairline-subtle)] overflow-y-auto mh-scroll">
              {filteredRecordings.map((sess) => {
                const isSelected = selectedReplay?.session.session_id === sess.session_id
                const isUnavailable = sess.recording_state === 'unavailable'
                return (
                  <div
                    key={sess.session_id}
                    role="button"
                    tabIndex={0}
                    data-testid={`recording-row-${sess.short_id}`}
                    onClick={() => void onSelectRecording(sess.session_id)}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter' || e.key === ' ') {
                        e.preventDefault()
                        void onSelectRecording(sess.session_id)
                      }
                    }}
                    className={cn(
                      'px-3 py-2.5 transition-colors',
                      isSelected
                        ? 'bg-[var(--mh-tonal-primary)]/50'
                        : 'hover:bg-[var(--mh-surface-hover)]',
                    )}
                  >
                    <div className="flex items-center justify-between gap-1.5">
                      <span className="truncate text-[12.5px] font-semibold text-[var(--mh-ink)]">
                        {sess.name || sess.short_id}
                      </span>
                      <Badge
                        tone={
                          isUnavailable
                            ? 'warning'
                            : sess.recording_state === 'compacted'
                              ? 'primary'
                              : 'success'
                        }
                        size="xs"
                        mono
                      >
                        {sess.recording_state}
                      </Badge>
                    </div>
                    <div className="mt-1 flex items-center justify-between gap-1 text-[11px] text-[var(--mh-ink-muted)]">
                      <span className="flex min-w-0 items-center gap-1">
                        <OsIcon os={sess.device_os} size={12} className="shrink-0" />
                        <span className="truncate">{sess.device_name}</span>
                      </span>
                      <span className="mh-mono">
                        {formatBytes(sess.recording_manifest.total_bytes)}
                      </span>
                    </div>
                    {isUnavailable && sess.recording_unavailable_reason && (
                      <div className="mt-1 text-[10.5px] text-[var(--mh-warning-ink)] mh-mono">
                        {sess.recording_unavailable_reason}
                      </div>
                    )}
                  </div>
                )
              })}
            </div>
          </Card>

          {/* Right: Teleport-Style Replay Player */}
          {selectedReplay ? (
            <Card
              padding="none"
              data-testid="replay-player-card"
              className="flex min-h-0 flex-col overflow-hidden"
            >
              {/* Player Header */}
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--mh-hairline)] bg-[var(--mh-surface-subtle)] px-3.5 py-2.5">
                <div className="flex min-w-0 flex-wrap items-center gap-2">
                  <span className="truncate text-[13px] font-semibold text-[var(--mh-ink)]">
                    {selectedReplay.session.name || selectedReplay.session.short_id} ·{' '}
                    {selectedReplay.session.device_name}
                  </span>
                  <Badge tone="success" size="xs" data-testid="replay-sanitizer-badge">
                    <ShieldCheck className="h-3 w-3" />
                    {tr(
                      `受限安全回放 (已净化 ${sanitizedBundle.totalStripped} 条查询/副作用序列)`,
                      `Restricted Sanitizer (${sanitizedBundle.totalStripped} side-effect seq stripped)`,
                    )}
                  </Badge>
                  {selectedReplay.manifest.compaction_gaps.length > 0 && (
                    <Badge tone="warning" size="xs" mono>
                      {selectedReplay.manifest.compaction_gaps.length} CompactionGap
                    </Badge>
                  )}
                </div>

                <div className="flex flex-wrap items-center gap-1.5">
                  <Button
                    size="xs"
                    variant={plainTextMode ? 'tonal' : 'secondary'}
                    icon={<FileText className="h-3 w-3" />}
                    data-testid="btn-toggle-plaintext"
                    onClick={() => setPlainTextMode((p) => !p)}
                  >
                    {plainTextMode ? tr('终端视图', 'Terminal View') : tr('纯文本日志', 'Plain Text')}
                  </Button>
                  <Button
                    size="xs"
                    variant={selectedReplay.session.pinned ? 'tonal' : 'secondary'}
                    icon={<Pin className="h-3 w-3" />}
                    data-testid="btn-replay-pin"
                    onClick={() => void onTogglePin(selectedReplay.session)}
                  >
                    {selectedReplay.session.pinned ? tr('取消固定', 'Unpin') : tr('固定', 'Pin')}
                  </Button>
                  <Button
                    size="xs"
                    variant="secondary"
                    icon={<Download className="h-3 w-3" />}
                    disabled={selectedReplay.manifest.recording_state === 'unavailable'}
                    data-testid="btn-open-export-modal"
                    onClick={() => onOpenExportModal(selectedReplay.session)}
                  >
                    {tr('导出 .cast / .mhrec', 'Export .cast / .mhrec')}
                  </Button>
                  <Button
                    size="xs"
                    variant="ghost"
                    icon={<Trash2 className="h-3 w-3 text-[var(--mh-error)]" />}
                    data-testid="btn-replay-delete"
                    onClick={() => void onDeleteRecording(selectedReplay.session)}
                  >
                    {tr('删除', 'Delete')}
                  </Button>
                </div>
              </div>

              {selectedReplay.manifest.recording_state === 'unavailable' ? (
                <div className="p-4">
                  <AlertBanner
                    tone="warning"
                    title={tr(
                      '录制不可用 (zero_local_blob_budget)',
                      'Recording Unavailable (zero_local_blob_budget)',
                    )}
                  >
                    {tr(
                      '该目标节点配置了 0 本地录制预算，未落盘任何 MHRec 帧。',
                      'Target node enforces zero local recording blob budget; no MHRec frames were written.',
                    )}
                  </AlertBanner>
                </div>
              ) : (
                <>
                  {/* Replay Stage */}
                  {plainTextMode ? (
                    <pre
                      data-testid="replay-plaintext-viewer"
                      className="min-h-[240px] flex-1 overflow-auto bg-[#111216] p-3.5 text-[12px] leading-relaxed text-[#e5e7eb] mh-mono mh-scroll"
                    >
                      {plainTextLog || tr('(暂无回放内容)', '(no replay text)')}
                    </pre>
                  ) : (
                    <div
                      ref={xtermHostRef}
                      data-testid="replay-xterm-canvas"
                      className="min-h-[240px] flex-1 overflow-hidden bg-[#111216] p-2.5"
                    />
                  )}

                  {/* OSC 133 Command Block Chapter Jump Markers */}
                  {selectedReplay.session.command_blocks.length > 0 && (
                    <div
                      data-testid="replay-chapter-markers"
                      className="flex flex-wrap items-center gap-1.5 border-t border-[var(--mh-hairline)] bg-[var(--mh-surface)] px-3.5 py-2"
                    >
                      <span className="text-[11px] font-semibold text-[var(--mh-ink-muted)]">
                        {tr('命令章节跳转 (OSC 133):', 'Command Chapters (OSC 133):')}
                      </span>
                      {selectedReplay.session.command_blocks.map((blk, idx) => (
                        <button
                          key={blk.block_id}
                          type="button"
                          data-testid={`replay-chapter-${blk.block_id}`}
                          onClick={() => {
                            setPlaying(false)
                            setCursorMs(Math.max(blk.replay_offset_ms ?? 0, 200))
                          }}
                          className="inline-flex max-w-[240px] items-center gap-1 rounded-full border border-[var(--mh-hairline)] bg-[var(--mh-surface-subtle)] px-2.5 py-0.5 text-[11px] text-[var(--mh-ink)] transition-colors hover:border-[var(--mh-primary)] hover:bg-[var(--mh-tonal-primary)]/40 mh-mono"
                        >
                          <span className="text-[var(--mh-primary-ink)]">#{idx + 1}</span>
                          <span className="truncate">
                            {blk.command_text ?? tr('(进程跃迁)', '(process block)')}
                          </span>
                          {blk.exit_code !== null && (
                            <span
                              className={
                                blk.exit_code === 0
                                  ? 'text-[var(--mh-success)]'
                                  : 'text-[var(--mh-error)]'
                              }
                            >
                              ({blk.exit_code})
                            </span>
                          )}
                        </button>
                      ))}
                    </div>
                  )}

                  {/* Transport & Speed Scrubber Bar */}
                  <div className="flex flex-wrap items-center gap-2.5 border-t border-[var(--mh-hairline)] bg-[var(--mh-surface-subtle)] px-3.5 py-2">
                    <Button
                      size="xs"
                      variant="primary"
                      data-testid="replay-play-pause"
                      icon={playing ? <Pause className="h-3 w-3" /> : <Play className="h-3 w-3" />}
                      onClick={() => {
                        if (!playing && cursorMs >= totalDurationMs) setCursorMs(0)
                        setPlaying((p) => !p)
                      }}
                    >
                      {playing ? tr('暂停', 'Pause') : tr('播放', 'Play')}
                    </Button>

                    <Button
                      size="xs"
                      variant="ghost"
                      icon={<RotateCcw className="h-3 w-3" />}
                      onClick={() => {
                        setPlaying(false)
                        setCursorMs(0)
                      }}
                    >
                      {tr('重播', 'Reset')}
                    </Button>

                    <input
                      type="range"
                      min={0}
                      max={totalDurationMs}
                      value={Math.min(cursorMs, totalDurationMs)}
                      onChange={(e) => {
                        setPlaying(false)
                        setCursorMs(Number(e.target.value))
                      }}
                      aria-label={tr('回放进度条', 'Replay timeline scrubber')}
                      data-testid="replay-scrubber"
                      className="min-w-[120px] flex-1 accent-[var(--mh-primary)]"
                    />

                    <span className="mh-mono text-[11px] text-[var(--mh-ink-secondary)]">
                      {(cursorMs / 1000).toFixed(1)}s / {(totalDurationMs / 1000).toFixed(1)}s
                    </span>

                    <div className="flex items-center gap-0.5 rounded-[7px] bg-[var(--mh-seg-track)] p-0.5">
                      {SPEED_OPTIONS.map((sp) => (
                        <button
                          key={sp}
                          type="button"
                          data-testid={`replay-speed-${sp}x`}
                          onClick={() => setSpeed(sp)}
                          className={cn(
                            'rounded-[5px] px-1.5 py-0.5 text-[11px] mh-mono transition-colors',
                            speed === sp
                              ? 'bg-[var(--mh-seg-thumb)] font-semibold text-[var(--mh-seg-thumb-ink)] shadow-[var(--mh-seg-thumb-shadow)]'
                              : 'text-[var(--mh-ink-secondary)] hover:text-[var(--mh-ink)]',
                          )}
                        >
                          {sp}×
                        </button>
                      ))}
                    </div>
                  </div>
                </>
              )}
            </Card>
          ) : null}
        </div>
      )}
    </div>
  )
}
