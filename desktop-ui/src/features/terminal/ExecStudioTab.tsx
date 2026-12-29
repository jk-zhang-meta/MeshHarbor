// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
/**
 * Tab 2 — Fleet Exec Studio (Multi-Host / @tag Target Picker, Typed Snippets,
 * Live Streaming Split Matrix with stdout/stderr separation, Re-run Failed &
 * Re-run with Unknown, secret_expired protection, and Searchable History).
 */
import { useEffect, useMemo, useState } from 'react'
import {
  AlertTriangle,
  BookMarked,
  CheckCircle2,
  Clock,
  KeyRound,
  Play,
  RotateCcw,
  ShieldAlert,
  SlidersHorizontal,
  Terminal,
  WifiOff,
  XCircle,
} from 'lucide-react'
import type {
  CreateExecJobInput,
  DesktopDeviceItem,
  ExecJobTargetRun,
  ExecJobView,
  ExecRunStatus,
  ExecSnippet,
  SnippetExecutionMode,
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
  Textarea,
  type BadgeTone,
} from '@/design-system'
import { useI18n } from '@/lib/i18n'
import { cn } from '@/lib/cn'

export interface ExecStudioTabProps {
  devices: DesktopDeviceItem[]
  jobs: ExecJobView[]
  snippets: ExecSnippet[]
  preselectedTargetId?: string
  selectedSnippetDraft: {
    snippet: ExecSnippet
    renderedCommand: string
    publicParams: Record<string, string>
    secretParams: Record<string, string>
  } | null
  onClearSnippetDraft: () => void
  onOpenSnippetsDrawer: () => void
  onOpenSnippetParamModal: (snippet: ExecSnippet) => void
  onRunJob: (input: CreateExecJobInput) => Promise<ExecJobView>
  onRerunJob: (jobId: string, includeUnknown: boolean) => Promise<void>
  onSelectJob?: (jobId: string) => Promise<void> | void
}

function runStatusMeta(status: ExecRunStatus): { tone: BadgeTone; label: string } {
  switch (status) {
    case 'succeeded':
      return { tone: 'success', label: 'succeeded' }
    case 'running':
      return { tone: 'primary', label: 'running' }
    case 'queued':
      return { tone: 'neutral', label: 'queued' }
    case 'failed':
      return { tone: 'error', label: 'failed' }
    case 'timed_out':
      return { tone: 'warning', label: 'timed_out' }
    case 'unreachable':
      return { tone: 'neutral', label: 'unreachable' }
    case 'unknown':
      return { tone: 'warning', label: 'unknown' }
    case 'secret_expired':
      return { tone: 'error', label: 'secret_expired' }
    case 'cancel_requested':
    case 'cancelled_before_start':
      return { tone: 'neutral', label: status }
  }
}

export function ExecStudioTab({
  devices,
  jobs,
  snippets,
  preselectedTargetId,
  selectedSnippetDraft,
  onClearSnippetDraft,
  onOpenSnippetsDrawer,
  onOpenSnippetParamModal,
  onRunJob,
  onRerunJob,
  onSelectJob,
}: ExecStudioTabProps) {
  const { tr } = useI18n()
  const [selectedTargets, setSelectedTargets] = useState<string[]>(() => {
    if (preselectedTargetId) return [preselectedTargetId]
    return devices
      .filter((d) => d.is_online !== false)
      .slice(0, 3)
      .map((d) => d.id)
  })
  const [targetsSeeded, setTargetsSeeded] = useState(() => selectedTargets.length > 0)
  const [command, setCommand] = useState('uname -a && uptime')
  const [execMode, setExecMode] = useState<SnippetExecutionMode>('ShellTyped')
  const [running, setRunning] = useState(false)
  const [activeJobId, setActiveJobId] = useState<string | null>(jobs[0]?.job_id ?? null)
  const [activeRunAttemptId, setActiveRunAttemptId] = useState<string | null>(
    jobs[0]?.runs[0]?.attempt_id ?? null,
  )
  const [streamFilter, setStreamFilter] = useState<'all' | 'stdout' | 'stderr'>('all')
  const [historySearch, setHistorySearch] = useState('')
  const [rerunning, setRerunning] = useState(false)
  const [redactedError, setRedactedError] = useState<string | null>(null)

  useEffect(() => {
    if (!targetsSeeded && devices.length > 0) {
      setTargetsSeeded(true)
      setSelectedTargets(
        devices
          .filter((d) => d.is_online !== false && d.status !== 'offline')
          .slice(0, 3)
          .map((d) => d.id),
      )
    }
  }, [devices, targetsSeeded])

  useEffect(() => {
    if (preselectedTargetId) {
      setTargetsSeeded(true)
      setSelectedTargets((prev) =>
        prev.includes(preselectedTargetId) ? prev : [preselectedTargetId, ...prev],
      )
    }
  }, [preselectedTargetId])

  useEffect(() => {
    if (selectedSnippetDraft) {
      setCommand(selectedSnippetDraft.renderedCommand)
      setExecMode(selectedSnippetDraft.snippet.execution_mode)
      setRedactedError(null)
    }
  }, [selectedSnippetDraft])

  useEffect(() => {
    if (!activeJobId && jobs[0]) {
      setActiveJobId(jobs[0].job_id)
      setActiveRunAttemptId(jobs[0].runs[0]?.attempt_id ?? null)
    }
  }, [jobs, activeJobId])

  // Board C P1 #4 & Round 3 #2: actively hydrate detail + stored output whenever
  // ANY job is selected OR its active attempt IDs advance (e.g. rerun).
  const resolvedActiveJob = useMemo(
    () => (activeJobId ? jobs.find((j) => j.job_id === activeJobId) : undefined) ?? jobs[0] ?? null,
    [jobs, activeJobId],
  )
  const resolvedActiveJobId = resolvedActiveJob?.job_id ?? null
  const resolvedActiveAttemptSig = resolvedActiveJob
    ? resolvedActiveJob.runs.map((r) => r.attempt_id).join('|')
    : ''
  useEffect(() => {
    if (resolvedActiveJobId && onSelectJob) {
      void onSelectJob(resolvedActiveJobId)
    }
  }, [resolvedActiveJobId, resolvedActiveAttemptSig, onSelectJob])

  const allTags = useMemo(() => {
    const set = new Set<string>()
    for (const d of devices) {
      for (const t of d.tags ?? []) set.add(t)
    }
    return Array.from(set).slice(0, 8)
  }, [devices])

  const activeJob = useMemo(
    () => jobs.find((j) => j.job_id === activeJobId) ?? jobs[0] ?? null,
    [jobs, activeJobId],
  )

  const activeRun: ExecJobTargetRun | null = useMemo(() => {
    if (!activeJob) return null
    return (
      activeJob.runs.find((r) => r.attempt_id === activeRunAttemptId) ??
      activeJob.runs[0] ??
      null
    )
  }, [activeJob, activeRunAttemptId])

  const filteredHistory = useMemo(() => {
    const q = historySearch.trim().toLowerCase()
    if (!q) return jobs
    return jobs.filter((j) =>
      `${j.title} ${j.command_preview} ${j.snippet_name ?? ''}`.toLowerCase().includes(q),
    )
  }, [jobs, historySearch])

  const hasFailedRuns = Boolean(
    activeJob?.runs.some(
      (r) => r.status === 'failed' || r.status === 'timed_out' || r.status === 'unreachable',
    ),
  )
  const hasUnknownRuns = Boolean(activeJob?.runs.some((r) => r.status === 'unknown'))
  const hasSecretExpiredRuns = Boolean(
    activeJob?.runs.some((r) => r.status === 'secret_expired'),
  )

  const toggleTarget = (id: string) => {
    setSelectedTargets((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id],
    )
  }

  const selectByTag = (tag: string) => {
    const matching = devices.filter((d) => (d.tags ?? []).includes(tag)).map((d) => d.id)
    setSelectedTargets((prev) => Array.from(new Set([...prev, ...matching])))
  }

  const handleDispatch = async () => {
    const trimmed = command.trim()
    if (selectedTargets.length === 0 || !trimmed) return
    setRedactedError(null)
    const usingStagedDraft = Boolean(
      selectedSnippetDraft && command === selectedSnippetDraft.renderedCommand,
    )
    if (!usingStagedDraft && trimmed.includes('[REDACTED]')) {
      setRedactedError(
        tr(
          '命令包含已脱敏的 [REDACTED] 占位符，请重新填写密钥参数后再执行。',
          'Command contains literal [REDACTED] placeholder. Supply fresh secret parameters before running.',
        ),
      )
      return
    }
    setRunning(true)
    try {
      const dispatchCommand = usingStagedDraft
        ? selectedSnippetDraft!.snippet.command_template
        : trimmed
      const created = await onRunJob({
        title: usingStagedDraft ? selectedSnippetDraft!.snippet.name : trimmed.slice(0, 48),
        target_agent_ids: selectedTargets,
        command: dispatchCommand,
        execution_mode: execMode,
        snippet_id: usingStagedDraft ? selectedSnippetDraft!.snippet.id : null,
        public_params: usingStagedDraft ? selectedSnippetDraft!.publicParams : undefined,
        secret_params: usingStagedDraft ? selectedSnippetDraft!.secretParams : undefined,
        timeout_secs: usingStagedDraft ? selectedSnippetDraft!.snippet.timeout_secs : 120,
      })
      if (usingStagedDraft) {
        onClearSnippetDraft()
        if (Object.keys(selectedSnippetDraft!.secretParams).length > 0 || trimmed.includes('[REDACTED]')) {
          setCommand('')
        }
      }
      setActiveJobId(created.job_id)
      setActiveRunAttemptId(created.runs[0]?.attempt_id ?? null)
    } finally {
      setRunning(false)
    }
  }

  const visibleChunks = useMemo(() => {
    if (!activeRun) return []
    return activeRun.chunks.filter((c) => streamFilter === 'all' || c.stream === streamFilter)
  }, [activeRun, streamFilter])

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-3" data-testid="terminal-exec-studio">
      {/* Top Composer: Target Picker + Command Editor */}
      <div className="grid grid-cols-1 gap-3 xl:grid-cols-[minmax(0,1fr)_minmax(0,1.25fr)]">
        {/* Multi-host & @tag Picker */}
        <Card padding="sm" data-testid="exec-target-picker" className="space-y-2.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="text-[12.5px] font-semibold text-[var(--mh-ink)]">
              {tr('目标主机与 @标签组', 'Target Hosts & @Tags')}
            </div>
            <div className="flex items-center gap-1.5">
              <Badge tone="primary" size="xs" mono>
                {tr(`已选 ${selectedTargets.length} 台`, `${selectedTargets.length} selected`)}
              </Badge>
              <Button
                size="xs"
                variant="ghost"
                onClick={() =>
                  setSelectedTargets(
                    devices.filter((d) => d.is_online !== false).map((d) => d.id),
                  )
                }
              >
                {tr('全选在线', 'All Online')}
              </Button>
              <Button size="xs" variant="ghost" onClick={() => setSelectedTargets([])}>
                {tr('清空', 'Clear')}
              </Button>
            </div>
          </div>

          {/* @tag Quick Selectors */}
          {allTags.length > 0 && (
            <div className="flex flex-wrap items-center gap-1">
              {allTags.map((tag) => (
                <button
                  key={tag}
                  type="button"
                  data-testid={`exec-tag-chip-${tag}`}
                  onClick={() => selectByTag(tag)}
                  className="rounded-full bg-[var(--mh-tonal-neutral)] px-2 py-0.5 text-[11px] font-medium text-[var(--mh-ink-secondary)] transition-colors hover:bg-[var(--mh-tonal-primary)] hover:text-[var(--mh-primary-ink)] mh-mono"
                >
                  @{tag}
                </button>
              ))}
            </div>
          )}

          {/* Device Pills */}
          <div className="grid max-h-[144px] grid-cols-1 gap-1.5 overflow-y-auto sm:grid-cols-2 mh-scroll">
            {devices.map((dev) => {
              const checked = selectedTargets.includes(dev.id)
              const online = dev.is_online !== false && dev.status !== 'offline'
              return (
                <button
                  key={dev.id}
                  type="button"
                  data-testid={`exec-host-toggle-${dev.name}`}
                  onClick={() => toggleTarget(dev.id)}
                  className={cn(
                    'flex items-center justify-between gap-2 rounded-[8px] border px-2.5 py-1.5 text-left text-[12px] transition-colors',
                    checked
                      ? 'border-[var(--mh-primary)] bg-[var(--mh-tonal-primary)]/50'
                      : 'border-[var(--mh-hairline)] bg-[var(--mh-surface-subtle)] hover:bg-[var(--mh-surface-hover)]',
                  )}
                >
                  <span className="flex min-w-0 items-center gap-1.5">
                    <OsIcon os={dev.os} size={14} className="shrink-0 text-[var(--mh-ink-secondary)]" />
                    <span className="truncate font-medium text-[var(--mh-ink)]">
                      {dev.display_name || dev.name}
                    </span>
                  </span>
                  <span
                    className={cn(
                      'h-2 w-2 shrink-0 rounded-full',
                      online ? 'bg-[var(--mh-success)]' : 'bg-[var(--mh-ink-muted)]',
                    )}
                    title={online ? tr('在线', 'Online') : tr('离线', 'Offline')}
                  />
                </button>
              )
            })}
          </div>
        </Card>

        {/* Command Editor + Snippets Controls */}
        <Card padding="sm" data-testid="exec-command-editor" className="flex flex-col gap-2.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="text-[12.5px] font-semibold text-[var(--mh-ink)]">
                {tr('批量执行编辑器', 'Fleet Command Editor')}
              </span>
              <Badge
                tone={
                  execMode === 'Argv'
                    ? 'success'
                    : execMode === 'ShellTyped'
                      ? 'primary'
                      : 'warning'
                }
                size="xs"
                mono
              >
                {execMode}
              </Badge>
              {selectedSnippetDraft &&
                Object.keys(selectedSnippetDraft.secretParams).length > 0 && (
                  <Badge tone="warning" size="xs">
                    <KeyRound className="h-3 w-3" />
                    {tr('含加密参数 (15m TTL)', 'Encrypted Secret (15m TTL)')}
                  </Badge>
                )}
            </div>

            <div className="flex flex-wrap items-center gap-1.5">
              <Button
                size="xs"
                variant="secondary"
                icon={<BookMarked className="h-3.5 w-3.5" />}
                data-testid="btn-open-snippets-drawer"
                onClick={onOpenSnippetsDrawer}
              >
                {tr(`指令库 (${snippets.length})`, `Snippets (${snippets.length})`)}
              </Button>
              {snippets[1] && (
                <Button
                  size="xs"
                  variant="tonal"
                  icon={<SlidersHorizontal className="h-3.5 w-3.5" />}
                  data-testid="btn-open-param-modal"
                  onClick={() => onOpenSnippetParamModal(snippets[1]!)}
                >
                  {tr('填写 {{param}}', 'Fill {{param}}')}
                </Button>
              )}
            </div>
          </div>

          <Textarea
            value={command}
            onChange={(e) => {
              const nextVal = e.target.value
              setCommand(nextVal)
              setRedactedError(null)
              if (selectedSnippetDraft) onClearSnippetDraft()
            }}
            rows={3}
            className="mh-mono text-[12px]"
            placeholder={tr('输入在多台主机并发执行的命令或从指令库载入…', 'Enter fleet command or load a typed snippet…')}
            data-testid="exec-command-textarea"
          />

          {redactedError && (
            <AlertBanner
              tone="warning"
              testId="exec-redacted-error-banner"
              title={tr('请重新提供密钥参数', 'Fresh secret parameters required')}
            >
              {redactedError}
            </AlertBanner>
          )}

          <div className="flex flex-wrap items-center justify-between gap-2">
            <SegmentedControl
              value={execMode}
              onChange={setExecMode}
              size="sm"
              ariaLabel={tr('执行模式', 'Execution mode')}
              options={[
                { value: 'Argv', label: 'Argv' },
                { value: 'ShellTyped', label: 'ShellTyped' },
                { value: 'RawShellTemplate', label: 'RawShell' },
              ]}
            />
            <Button
              variant="primary"
              size="sm"
              loading={running}
              disabled={selectedTargets.length === 0 || !command.trim()}
              icon={<Play className="h-3.5 w-3.5" />}
              data-testid="btn-run-fleet-exec"
              onClick={() => void handleDispatch()}
            >
              {tr(`在 ${selectedTargets.length} 台主机执行`, `Run on ${selectedTargets.length} Hosts`)}
            </Button>
          </div>
        </Card>
      </div>

      {/* Explicit secret_expired Banner when present */}
      {hasSecretExpiredRuns && (
        <AlertBanner
          tone="error"
          testId="exec-secret-expired-banner"
          title={tr(
            '检测到 secret_expired 尝试：短期加密参数已过期并拒绝启动',
            'secret_expired detected: encrypted secret TTL elapsed before spawn',
          )}
          action={
            snippets[1] ? (
              <Button
                size="xs"
                variant="secondary"
                onClick={() => onOpenSnippetParamModal(snippets[1]!)}
              >
                {tr('重新提供密钥参数', 'Supply Fresh Secrets')}
              </Button>
            ) : undefined
          }
        >
          {tr(
            '出于安全隔离，15 分钟 TTL 过期的 secret 不会跨重试保留，需重新填写密钥后提交新执行尝试。',
            'Secrets are stored in 15m TTL AES-256-GCM exec_attempt_secrets and zeroized on expiry; re-submit with fresh secrets.',
          )}
        </AlertBanner>
      )}

      {/* Live Streaming Split Matrix */}
      {activeJob ? (
        <div
          data-testid="exec-split-matrix"
          className="grid min-h-[320px] flex-1 grid-cols-1 gap-3 lg:grid-cols-[310px_minmax(0,1fr)]"
        >
          {/* Left: Per-Host Live Status Rail */}
          <Card padding="none" className="flex min-h-0 flex-col overflow-hidden">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--mh-hairline)] bg-[var(--mh-surface-subtle)] px-3 py-2">
              <div className="min-w-0">
                <div className="truncate text-[12.5px] font-semibold text-[var(--mh-ink)]">
                  {activeJob.title}
                </div>
                <div className="text-[11px] text-[var(--mh-ink-muted)] mh-mono">
                  {activeJob.runs.length} {tr('台目标', 'hosts')} · {activeJob.execution_mode}
                </div>
              </div>
              <div className="flex flex-wrap items-center gap-1">
                {hasFailedRuns && (
                  <Button
                    size="xs"
                    variant="secondary"
                    loading={rerunning}
                    icon={<RotateCcw className="h-3 w-3" />}
                    data-testid="btn-rerun-failed"
                    onClick={async () => {
                      setRerunning(true)
                      try {
                        await onRerunJob(activeJob.job_id, false)
                      } finally {
                        setRerunning(false)
                      }
                    }}
                  >
                    {tr('重跑失败', 'Re-run Failed')}
                  </Button>
                )}
                {hasUnknownRuns && (
                  <Button
                    size="xs"
                    variant="tonal"
                    loading={rerunning}
                    icon={<AlertTriangle className="h-3 w-3" />}
                    data-testid="btn-rerun-unknown"
                    onClick={async () => {
                      setRerunning(true)
                      try {
                        await onRerunJob(activeJob.job_id, true)
                      } finally {
                        setRerunning(false)
                      }
                    }}
                  >
                    {tr('含 Unknown 重跑', 'Re-run with Unknown')}
                  </Button>
                )}
              </div>
            </div>

            <div className="flex-1 divide-y divide-[var(--mh-hairline-subtle)] overflow-y-auto mh-scroll">
              {activeJob.runs.map((run) => {
                const st = runStatusMeta(run.status)
                const isSelected = activeRun?.attempt_id === run.attempt_id
                return (
                  <button
                    key={run.attempt_id}
                    type="button"
                    data-testid={`exec-run-row-${run.device_name}`}
                    onClick={() => setActiveRunAttemptId(run.attempt_id)}
                    className={cn(
                      'flex w-full flex-col gap-1 px-3 py-2.5 text-left transition-colors',
                      isSelected
                        ? 'bg-[var(--mh-tonal-primary)]/50'
                        : 'hover:bg-[var(--mh-surface-hover)]',
                    )}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="flex min-w-0 items-center gap-1.5">
                        {run.status === 'succeeded' ? (
                          <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-[var(--mh-success)]" />
                        ) : run.status === 'unreachable' ? (
                          <WifiOff className="h-3.5 w-3.5 shrink-0 text-[var(--mh-ink-muted)]" />
                        ) : run.status === 'unknown' ? (
                          <ShieldAlert className="h-3.5 w-3.5 shrink-0 text-[var(--mh-warning)]" />
                        ) : (
                          <XCircle className="h-3.5 w-3.5 shrink-0 text-[var(--mh-error)]" />
                        )}
                        <span className="truncate text-[12.5px] font-semibold text-[var(--mh-ink)]">
                          {run.device_name}
                        </span>
                      </span>
                      <Badge tone={st.tone} size="xs" mono>
                        {st.label}
                      </Badge>
                    </div>

                    <div className="flex flex-wrap items-center justify-between gap-1 text-[11px] text-[var(--mh-ink-muted)] mh-mono">
                      <span>
                        {run.exit_code !== null ? `exit ${run.exit_code}` : 'exit —'} ·{' '}
                        {Number.isFinite(run.duration_ms) ? (run.duration_ms / 1000).toFixed(1) : '0.0'}s
                      </span>
                      <span className="truncate">
                        {run.containment_status} · {run.output_drain_status}
                      </span>
                    </div>
                  </button>
                )
              })}
            </div>
          </Card>

          {/* Right: Colorized stdout / stderr Viewer (always crisp dark console ground in Light & Dark modes) */}
          <div className="flex min-h-0 flex-col overflow-hidden rounded-[12px] border border-[var(--mh-border-strong)] bg-[#111216] text-white shadow-[var(--mh-card-shadow)]">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/10 bg-[#18191f] px-3 py-2">
              <div className="flex min-w-0 items-center gap-2">
                <Terminal className="h-3.5 w-3.5 text-sky-400" />
                <span className="truncate text-[12.5px] font-semibold text-white">
                  {activeRun?.device_name ?? '—'}
                </span>
                {activeRun && (
                  <span
                    className={cn(
                      'inline-flex items-center rounded-full px-2 py-[2px] text-[10.5px] font-semibold mh-mono',
                      activeRun.status === 'succeeded'
                        ? 'bg-emerald-500/20 text-emerald-300'
                        : activeRun.status === 'failed' || activeRun.status === 'secret_expired'
                          ? 'bg-rose-500/20 text-rose-300'
                          : 'bg-amber-500/20 text-amber-200',
                    )}
                  >
                    {activeRun.status}
                  </span>
                )}
              </div>

              <div className="flex items-center gap-1">
                {(['all', 'stdout', 'stderr'] as const).map((f) => (
                  <button
                    key={f}
                    type="button"
                    data-testid={`exec-stream-filter-${f}`}
                    onClick={() => setStreamFilter(f)}
                    className={cn(
                      'rounded-[6px] px-2 py-0.5 text-[11px] font-medium mh-mono transition-colors',
                      streamFilter === f
                        ? 'bg-sky-500/30 text-sky-200'
                        : 'bg-white/10 text-white/75 hover:bg-white/18 hover:text-white',
                    )}
                  >
                    {f}
                  </button>
                ))}
              </div>
            </div>

            {activeRun?.error_detail && (
              <div className="border-b border-amber-400/20 bg-amber-950/60 px-3 py-1.5 text-[11.5px] text-amber-200">
                {activeRun.error_detail}
              </div>
            )}

            <div
              data-testid="exec-output-viewer"
              className="flex-1 overflow-auto bg-[#111216] p-3 text-[12px] leading-relaxed mh-mono mh-scroll"
            >
              {visibleChunks.length === 0 ? (
                <div className="py-10 text-center text-white/55">
                  {tr('当前筛选下无输出流分片。', 'No output chunks for current stream filter.')}
                </div>
              ) : (
                visibleChunks.map((chunk, idx) => (
                  <div
                    key={`${chunk.stream}-${chunk.stream_offset}-${idx}`}
                    className={cn(
                      'whitespace-pre-wrap break-words',
                      chunk.stream === 'stderr' ? 'text-rose-300' : 'text-emerald-200',
                    )}
                  >
                    <span className="mr-2 select-none text-[10px] text-white/45">
                      [{chunk.stream}]
                    </span>
                    {chunk.text}
                  </div>
                ))
              )}
            </div>
          </div>
        </div>
      ) : (
        <Card>
          <EmptyState
            icon={<Terminal className="h-5 w-5" />}
            title={tr('暂无批量执行任务记录', 'No fleet execution jobs yet')}
            description={tr(
              '选择目标主机或 @标签组并运行命令，实时观察每台主机的 stdout/stderr 与退出状态。',
              'Select hosts or @tags above and run a command to stream per-host stdout/stderr and exit outcomes.',
            )}
          />
        </Card>
      )}

      {/* Searchable Execution History */}
      <Card padding="sm" data-testid="exec-history-card" className="space-y-2.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-1.5 text-[12.5px] font-semibold text-[var(--mh-ink)]">
            <Clock className="h-3.5 w-3.5 text-[var(--mh-ink-muted)]" />
            <span>{tr('执行历史', 'Execution History')}</span>
            <Badge tone="neutral" size="xs" mono>
              {filteredHistory.length}
            </Badge>
          </div>
          <SearchInput
            value={historySearch}
            onChange={setHistorySearch}
            onClear={() => setHistorySearch('')}
            size="sm"
            placeholder={tr('搜索历史任务或指令…', 'Search job history…')}
            className="w-60"
          />
        </div>

        {filteredHistory.length === 0 ? (
          <div className="py-4 text-center text-[12px] text-[var(--mh-ink-muted)]">
            {tr('无匹配的历史任务', 'No matching execution history')}
          </div>
        ) : (
          <div className="divide-y divide-[var(--mh-hairline-subtle)]">
            {filteredHistory.map((job) => {
              const okCount = job.runs.filter((r) => r.status === 'succeeded').length
              const isSelected = activeJob?.job_id === job.job_id
              return (
                <button
                  key={job.job_id}
                  type="button"
                  data-testid={`exec-history-item-${job.job_id}`}
                  onClick={() => {
                    setActiveJobId(job.job_id)
                    setActiveRunAttemptId(job.runs[0]?.attempt_id ?? null)
                    void onSelectJob?.(job.job_id)
                  }}
                  className={cn(
                    'flex w-full flex-wrap items-center justify-between gap-2 px-2 py-2 text-left text-[12px] transition-colors',
                    isSelected
                      ? 'rounded-[7px] bg-[var(--mh-tonal-primary)]/45'
                      : 'hover:bg-[var(--mh-surface-hover)]',
                  )}
                >
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-1.5">
                      <span className="truncate font-semibold text-[var(--mh-ink)]">
                        {job.title}
                      </span>
                      <Badge tone="neutral" size="xs" mono>
                        {job.execution_mode}
                      </Badge>
                      {job.has_secret_params && (
                        <Badge tone="warning" size="xs">
                          {tr('密钥已脱敏', 'Redacted')}
                        </Badge>
                      )}
                    </div>
                    <div className="mt-0.5 truncate mh-mono text-[11px] text-[var(--mh-ink-muted)]">
                      {job.command_preview}
                    </div>
                  </div>
                  <div className="flex shrink-0 items-center gap-2 mh-mono text-[11px] text-[var(--mh-ink-secondary)]">
                    <span>
                      {okCount}/{job.runs.length} ok
                    </span>
                  </div>
                </button>
              )
            })}
          </div>
        )}
      </Card>
    </div>
  )
}
