// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
/**
 * Native-DOM-chrome `@xterm/xterm` viewport host.
 *
 * Mounts the persistent xterm container owned by `terminalStreamManager`
 * (outside route boundaries), renders ZERO in-band overlay bytes, handles
 * ResizeObserver + font-settle Writer-only resize, WebGL/DOM fallback badge,
 * Reconnecting skeleton/pill, and in-pane `@xterm/addon-search` bar.
 */
import { useEffect, useRef, useState } from 'react'
import {
  AlertTriangle,
  ArrowUpRight,
  ChevronDown,
  ChevronUp,
  Columns2,
  Eye,
  FolderOpen,
  Info,
  Loader2,
  Power,
  Radio,
  RefreshCw,
  Search,
  Send,
  ShieldAlert,
  X,
} from 'lucide-react'
import type { SshSessionSummary } from '@/platform'
import { Button } from '@/design-system'
import { useI18n } from '@/lib/i18n'
import { useTheme } from '@/lib/theme'
import { cn } from '@/lib/cn'
import {
  terminalStreamManager,
  type ManagedPaneSnapshot,
} from './terminalStreamManager'

export interface TerminalViewportProps {
  session: SshSessionSummary
  pane: ManagedPaneSnapshot
  isSplitPane?: boolean
  nativeAppLabel: string
  onOpenNativeHandoff: () => void
  onRequestWriterConflict: () => void
  onToggleWatch: () => void
  onSendSignal: (sig: 'INT' | 'TERM' | 'HUP' | 'QUIT') => void
  onRequestKill: () => void
  onRequestPeek: () => void
  onOpenInspector: () => void
  onToggleSplit?: () => void
  onClosePane?: () => void
}

export function TerminalViewport({
  session,
  pane,
  isSplitPane = false,
  nativeAppLabel,
  onOpenNativeHandoff,
  onRequestWriterConflict,
  onToggleWatch,
  onSendSignal,
  onRequestKill,
  onRequestPeek,
  onOpenInspector,
  onToggleSplit,
  onClosePane,
}: TerminalViewportProps) {
  const { tr } = useI18n()
  const { isDark } = useTheme()
  const containerRef = useRef<HTMLDivElement>(null)
  const [searchOpen, setSearchOpen] = useState(false)
  const [searchTerm, setSearchTerm] = useState('')
  const [signalMenuOpen, setSignalMenuOpen] = useState(false)

  useEffect(() => {
    terminalStreamManager.setThemeMode(isDark ? 'dark' : 'light')
  }, [isDark])

  useEffect(() => {
    const el = containerRef.current
    if (!el) return
    const detach = terminalStreamManager.attachViewport(session.session_id, el)

    let rafId: number | null = null
    const scheduleFit = () => {
      if (rafId !== null) cancelAnimationFrame(rafId)
      rafId = requestAnimationFrame(() => {
        rafId = null
        terminalStreamManager.fitAndEmitWriterResize(session.session_id, el)
      })
    }

    const observer =
      typeof ResizeObserver !== 'undefined' ? new ResizeObserver(scheduleFit) : null
    observer?.observe(el)

    if (typeof document !== 'undefined' && document.fonts?.ready) {
      void document.fonts.ready.then(scheduleFit).catch(() => {})
    }

    return () => {
      if (rafId !== null) cancelAnimationFrame(rafId)
      observer?.disconnect()
      detach()
    }
  }, [session.session_id])

  const isWriter = pane.role === 'writer'
  const isRecording =
    session.recording_state === 'active' || session.recording_state === 'compacted'

  return (
    <div
      data-testid={isSplitPane ? 'terminal-split-pane' : 'terminal-primary-pane'}
      data-session-id={session.session_id}
      className="flex min-h-[340px] min-w-0 flex-1 flex-col overflow-hidden rounded-[12px] border border-[var(--mh-border-strong)] bg-[#111216] shadow-[var(--mh-card-shadow)]"
    >
      {/* Native DOM Chrome Bar (ZERO in-band overlay bytes!) */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/10 bg-[#18191f] px-3 py-2 text-[#e5e7eb]">
        <div className="flex min-w-0 flex-wrap items-center gap-1.5">
          <span
            title={session.cwd ?? '~'}
            className="inline-flex max-w-[210px] min-w-0 items-center gap-1 rounded-[6px] bg-white/8 px-2 py-0.5 text-[11.5px] text-white/85 mh-mono"
          >
            <FolderOpen className="h-3 w-3 shrink-0 text-sky-400" aria-hidden="true" />
            <span className="truncate">{session.cwd ?? '~'}</span>
          </span>

          <span
            data-testid="pane-role-chip"
            className={cn(
              'inline-flex items-center rounded-full px-2 py-[2px] text-[10.5px] font-semibold mh-mono',
              isWriter
                ? 'bg-sky-500/22 text-sky-200 border border-sky-400/30'
                : 'bg-white/10 text-white/80 border border-white/12',
            )}
          >
            {isWriter
              ? tr(`写入者 · gen ${pane.writerGen}`, `Writer · gen ${pane.writerGen}`)
              : tr('只读观察者', 'Watcher · Read-Only')}
          </span>

          {isRecording && (
            <span
              data-testid="pane-rec-indicator"
              className="inline-flex items-center gap-1 rounded-full bg-red-500/22 px-2 py-[2px] text-[10.5px] font-semibold text-red-300"
            >
              <span className="h-1.5 w-1.5 rounded-full bg-red-400" aria-hidden="true" />
              REC
            </span>
          )}

          {session.recording_unavailable_reason === 'zero_local_blob_budget' && (
            <span
              data-testid="pane-zero-budget-chip"
              className="inline-flex items-center rounded-full bg-amber-500/22 px-2 py-[2px] text-[10.5px] font-medium text-amber-200"
            >
              {tr('0 本地录制预算', 'Zero Blob Budget')}
            </span>
          )}

          {pane.webglFallbackReason ? (
            <span
              data-testid="pane-webgl-fallback-badge"
              className="inline-flex items-center gap-1 rounded-full bg-amber-500/20 px-2 py-[2px] text-[10.5px] font-medium text-amber-200"
            >
              <AlertTriangle className="h-3 w-3 shrink-0" aria-hidden="true" />
              <span>{tr('DOM 渲染降级 (WebGL 丢失)', 'DOM Renderer (WebGL Lost)')}</span>
              <button
                type="button"
                onClick={() => terminalStreamManager.retryWebgl(session.session_id)}
                className="ml-0.5 underline hover:text-white"
              >
                {tr('重试', 'Retry')}
              </button>
            </span>
          ) : (
            <span
              data-testid="pane-renderer-chip"
              className="rounded-full bg-white/8 px-2 py-[2px] text-[10.5px] text-white/65 mh-mono"
            >
              {pane.rendererMode === 'webgl' ? 'WebGL' : 'DOM'} · {pane.cols}×{pane.rows}
            </span>
          )}

          {pane.reconnecting && (
            <span
              data-testid="pane-reconnecting-pill"
              className="inline-flex items-center gap-1 rounded-full bg-sky-500/20 px-2 py-[2px] text-[10.5px] font-medium text-sky-200"
            >
              <Loader2 className="h-3 w-3 mh-spin" aria-hidden="true" />
              {tr('正在重连…', 'Reconnecting…')}
            </span>
          )}
        </div>

        {/* Action Cluster */}
        <div className="flex flex-wrap items-center gap-1">
          <button
            type="button"
            data-testid="btn-native-handoff"
            onClick={onOpenNativeHandoff}
            title={tr(
              `以无凭据事务移交至 ${nativeAppLabel}`,
              `Transactional zero-credential handoff to ${nativeAppLabel}`,
            )}
            className={cn(
              'inline-flex items-center gap-1 rounded-[7px] border border-sky-400/35 bg-sky-500/20 font-medium text-sky-200 transition-colors hover:bg-sky-500/30',
              isSplitPane ? 'px-1.5 py-0.5 text-[10.5px]' : 'px-2 py-1 text-[11px]',
            )}
          >
            <ArrowUpRight className="h-3 w-3 shrink-0" aria-hidden="true" />
            <span>
              {isSplitPane
                ? tr('原生', 'Native')
                : tr('在原生终端打开', 'Open in Native Terminal')}
            </span>
          </button>

          <button
            type="button"
            data-testid="btn-writer-conflict"
            onClick={onRequestWriterConflict}
            className={cn(
              'inline-flex items-center gap-1 rounded-[7px] bg-white/10 font-medium text-white/90 transition-colors hover:bg-white/18',
              isSplitPane ? 'px-1.5 py-0.5 text-[10.5px]' : 'px-2 py-1 text-[11px]',
            )}
          >
            <ShieldAlert className="h-3 w-3 shrink-0 text-amber-300" aria-hidden="true" />
            <span>{isSplitPane ? tr('移交', 'Handoff') : tr('移交 / 接管', 'Handoff / Steal')}</span>
          </button>

          <button
            type="button"
            data-testid="btn-toggle-watch"
            onClick={onToggleWatch}
            className={cn(
              'inline-flex items-center gap-1 rounded-[7px] bg-white/10 text-white/85 transition-colors hover:bg-white/18',
              isSplitPane ? 'px-1.5 py-0.5 text-[10.5px]' : 'px-2 py-1 text-[11px]',
            )}
            title={isWriter ? tr('切为只读观察', 'Switch to Watch') : tr('切为写入控制', 'Acquire Writer')}
          >
            <Eye className="h-3 w-3 shrink-0" aria-hidden="true" />
            <span>{isWriter ? tr('旁观', 'Watch') : tr('控制', 'Write')}</span>
          </button>

          <div className="relative">
            <button
              type="button"
              data-testid="btn-signal-menu"
              onClick={() => setSignalMenuOpen((prev) => !prev)}
              title={tr('发送 POSIX 信号', 'Send POSIX signal')}
              className={cn(
                'inline-flex items-center justify-center gap-1 rounded-[7px] bg-white/10 text-white/85 transition-colors hover:bg-white/18',
                isSplitPane ? 'h-6 w-6' : 'px-2 py-1 text-[11px]',
              )}
            >
              <Send className="h-3 w-3 shrink-0" aria-hidden="true" />
              {!isSplitPane && <span>{tr('信号', 'Signal')}</span>}
            </button>
            {signalMenuOpen && (
              <div
                data-testid="signal-popover"
                className="absolute right-0 top-full z-20 mt-1 w-32 rounded-[9px] border border-white/15 bg-[#1f2028] p-1 shadow-xl"
              >
                {(['INT', 'TERM', 'HUP', 'QUIT'] as const).map((sig) => (
                  <button
                    key={sig}
                    type="button"
                    onClick={() => {
                      setSignalMenuOpen(false)
                      onSendSignal(sig)
                    }}
                    className="flex w-full items-center justify-between rounded-[6px] px-2.5 py-1.5 text-left text-[11.5px] text-white/85 hover:bg-white/10 mh-mono"
                  >
                    <span>SIG{sig}</span>
                  </button>
                ))}
              </div>
            )}
          </div>

          <button
            type="button"
            data-testid="btn-peek-session"
            onClick={onRequestPeek}
            title={tr('按需快照预览', 'On-demand Peek preview')}
            className={cn(
              'inline-flex items-center justify-center rounded-[7px] bg-white/8 text-white/80 transition-colors hover:bg-white/15',
              isSplitPane ? 'h-6 w-6' : 'h-7 w-7',
            )}
          >
            <Radio className="h-3.5 w-3.5" aria-hidden="true" />
          </button>

          <button
            type="button"
            data-testid="btn-pane-search"
            onClick={() => setSearchOpen((prev) => !prev)}
            title={tr('在终端缓冲区中查找', 'Search terminal buffer')}
            className={cn(
              'inline-flex items-center justify-center rounded-[7px] transition-colors',
              isSplitPane ? 'h-6 w-6' : 'h-7 w-7',
              searchOpen
                ? 'bg-sky-500/30 text-sky-200'
                : 'bg-white/8 text-white/80 hover:bg-white/15',
            )}
          >
            <Search className="h-3.5 w-3.5" aria-hidden="true" />
          </button>

          {onToggleSplit && (
            <button
              type="button"
              data-testid="btn-toggle-split"
              onClick={onToggleSplit}
              title={tr('并排分屏', 'Toggle side-by-side split')}
              className={cn(
                'inline-flex items-center justify-center rounded-[7px] bg-white/8 text-white/80 transition-colors hover:bg-white/15',
                isSplitPane ? 'h-6 w-6' : 'h-7 w-7',
              )}
            >
              <Columns2 className="h-3.5 w-3.5" aria-hidden="true" />
            </button>
          )}

          <button
            type="button"
            data-testid="btn-open-inspector"
            onClick={onOpenInspector}
            title={tr('会话详情与持久性能力', 'Session Inspector')}
            className={cn(
              'inline-flex items-center justify-center rounded-[7px] bg-white/8 text-white/80 transition-colors hover:bg-white/15',
              isSplitPane ? 'h-6 w-6' : 'h-7 w-7',
            )}
          >
            <Info className="h-3.5 w-3.5" aria-hidden="true" />
          </button>

          <button
            type="button"
            data-testid="btn-kill-session"
            onClick={onRequestKill}
            title={tr('终止会话进程', 'Kill session process')}
            className={cn(
              'inline-flex items-center justify-center rounded-[7px] bg-red-500/18 text-red-300 transition-colors hover:bg-red-500/30',
              isSplitPane ? 'h-6 w-6' : 'h-7 w-7',
            )}
          >
            <Power className="h-3.5 w-3.5" aria-hidden="true" />
          </button>

          {onClosePane && (
            <button
              type="button"
              data-testid="btn-close-split-pane"
              onClick={onClosePane}
              title={tr('关闭分屏', 'Close split pane')}
              className={cn(
                'inline-flex items-center justify-center rounded-[7px] bg-white/8 text-white/75 transition-colors hover:bg-white/15',
                isSplitPane ? 'h-6 w-6' : 'h-7 w-7',
              )}
            >
              <X className="h-3.5 w-3.5" aria-hidden="true" />
            </button>
          )}
        </div>
      </div>

      {/* Optional in-pane Search Bar (`@xterm/addon-search`) */}
      {searchOpen && (
        <div
          data-testid="pane-search-bar"
          className="flex items-center gap-1.5 border-b border-white/10 bg-[#1d1f27] px-3 py-1.5 text-white"
        >
          <Search className="h-3.5 w-3.5 text-white/60" aria-hidden="true" />
          <input
            type="text"
            value={searchTerm}
            onChange={(e) => {
              setSearchTerm(e.target.value)
              terminalStreamManager.searchInPane(session.session_id, e.target.value, 'next')
            }}
            onKeyDown={(e) => {
              if (e.key === 'Enter') {
                terminalStreamManager.searchInPane(
                  session.session_id,
                  searchTerm,
                  e.shiftKey ? 'prev' : 'next',
                )
              } else if (e.key === 'Escape') {
                setSearchOpen(false)
              }
            }}
            placeholder={tr('搜索当前终端输出…', 'Search terminal output…')}
            className="h-6 min-w-0 flex-1 bg-transparent text-[12px] text-white placeholder:text-white/45 focus:outline-none"
          />
          <Button
            size="xs"
            variant="ghost"
            className="text-white/80 hover:bg-white/10"
            onClick={() => terminalStreamManager.searchInPane(session.session_id, searchTerm, 'prev')}
          >
            <ChevronUp className="h-3.5 w-3.5" />
          </Button>
          <Button
            size="xs"
            variant="ghost"
            className="text-white/80 hover:bg-white/10"
            onClick={() => terminalStreamManager.searchInPane(session.session_id, searchTerm, 'next')}
          >
            <ChevronDown className="h-3.5 w-3.5" />
          </Button>
          <button
            type="button"
            onClick={() => setSearchOpen(false)}
            className="flex h-6 w-6 items-center justify-center rounded text-white/60 hover:bg-white/10 hover:text-white"
          >
            <X className="h-3.5 w-3.5" />
          </button>
        </div>
      )}

      {/* Reconnecting or disconnected bar with genuine epoch-fenced reconnect (Board C P2 #3) */}
      {(pane.reconnecting || !pane.connected) && (
        <div
          data-testid="pane-reconnecting-skeleton"
          className="flex items-center justify-between border-b border-sky-400/20 bg-sky-950/60 px-3 py-1.5 text-[11.5px] text-sky-200"
        >
          <span className="flex items-center gap-2">
            <RefreshCw className={cn('h-3.5 w-3.5', pane.reconnecting && 'mh-spin')} aria-hidden="true" />
            {pane.reconnecting
              ? tr(
                  '传输链路已断开，正在通过 PrepareReconnect/CommitReconnect 恢复写入租约…',
                  'Carrier interrupted — restoring writer lease via PrepareReconnect/CommitReconnect…',
                )
              : pane.lastError ||
                tr(
                  '终端流已断开，点击重新连接以在当前会话纪元下建立新流。',
                  'Terminal stream disconnected — click Reconnect to open a fresh stream in the current account epoch.',
                )}
          </span>
          <button
            type="button"
            data-testid="btn-pane-reconnect"
            onClick={() =>
              void terminalStreamManager
                .reconnectSession(session, { role: pane.role })
                .catch(() => {})
            }
            className="rounded bg-sky-500/25 px-2 py-0.5 text-[11px] font-medium hover:bg-sky-500/40"
          >
            {tr('重新连接', 'Reconnect')}
          </button>
        </div>
      )}

      {/* Persistent `@xterm/xterm` DOM Host */}
      <div
        ref={containerRef}
        data-testid="xterm-canvas-host"
        className="relative min-h-[260px] flex-1 overflow-hidden bg-[#111216] p-2"
      />

      {/* Calm Footer Telemetry Strip (DOM-native, outside PTY stream) */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-t border-white/10 bg-[#16171d] px-3 py-1 text-[11px] text-white/60 mh-mono">
        <div className="flex flex-wrap items-center gap-3">
          <span>
            {tr('本地调度', 'sched')}:{' '}
            <strong className="text-white/85">
              {session.latency.local_sched_ms !== null ? `${session.latency.local_sched_ms.toFixed(1)}ms` : '—'}
            </strong>
          </span>
          <span>
            RTT:{' '}
            <strong className="text-white/85">
              {session.latency.transport_rtt_ms !== null
                ? `${session.latency.transport_rtt_ms.toFixed(1)}ms`
                : '—'}
            </strong>
          </span>
          <span>
            PTY:{' '}
            <strong className="text-white/85">
              {session.latency.pty_commit_ms !== null ? `${session.latency.pty_commit_ms.toFixed(1)}ms` : '—'}
            </strong>
          </span>
        </div>
        <div className="flex items-center gap-3">
          <span>
            {tr('流式背压确认', 'acked')}: {pane.ackedBytes} B
          </span>
          <span>gen={pane.outputGeneration}</span>
        </div>
      </div>
    </div>
  )
}
