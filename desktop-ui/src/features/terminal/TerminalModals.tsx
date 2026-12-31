// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
/**
 * All Apple Sequoia HIG Modals, Drawers & Popovers for MeshHarbor Terminal:
 * - NewSessionDialog
 * - WriterConflictDialog (Handoff / Steal / Watch)
 * - KillConfirmDialog
 * - ExportRecordingDialog (.cast with UTF-8 loss notice / .mhrec byte-exact)
 * - SessionInspectorDrawer (5-axis PersistenceCapabilities, process tree, provenance blocks, 3-split latency, manifest)
 * - SnippetsDrawer (Argv / ShellTyped / RawShellTemplate + 0-snippet empty state)
 * - SnippetParamFormDialog (typed {{param}} form with Secret Redaction badge)
 * - PeekPreviewDialog (on-demand preview card without attaching)
 */
import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import {
  Check,
  Code2,
  Copy,
  Cpu,
  Download,
  Eye,
  FileCode2,
  FolderOpen,
  KeyRound,
  Lock,
  Pin,
  Plus,
  Shield,
  ShieldAlert,
  ShieldCheck,
  TerminalSquare,
  Trash2,
  Zap,
} from 'lucide-react'
import type {
  DesktopDeviceItem,
  ExecSnippet,
  OpenSessionInput,
  PersistenceAxisVerdict,
  RecordingExportResult,
  SessionPeekPreview,
  SnippetExecutionMode,
  SshSessionSummary,
  WriterConflictDetail,
} from '@/platform'
import {
  AlertBanner,
  Badge,
  Button,
  Card,
  Dialog,
  Drawer,
  EmptyState,
  Input,
  OsIcon,
  Select,
  Switch,
  Textarea,
  type BadgeTone,
} from '@/design-system'
import { formatBytes } from '@/lib/format'
import { useI18n } from '@/lib/i18n'
import { cn } from '@/lib/cn'

function FormField({
  label,
  hint,
  children,
}: {
  label: ReactNode
  hint?: ReactNode
  children: ReactNode
}) {
  return (
    <div className="space-y-1">
      <div className="text-[12px] font-medium text-[var(--mh-ink-secondary)]">{label}</div>
      {children}
      {hint && <p className="text-[11px] text-[var(--mh-ink-muted)]">{hint}</p>}
    </div>
  )
}

// ── 1. New Session Modal ───────────────────────────────────────────────────

export interface NewSessionDialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  devices: DesktopDeviceItem[]
  extraTargetDevice?: DesktopDeviceItem
  defaultAgentId?: string
  onSubmit: (input: OpenSessionInput) => Promise<void>
}

export function NewSessionDialog({
  open,
  onOpenChange,
  devices,
  extraTargetDevice,
  defaultAgentId,
  onSubmit,
}: NewSessionDialogProps) {
  const { tr } = useI18n()
  const allDevices = useMemo(
    () =>
      extraTargetDevice && !devices.some((d) => d.id === extraTargetDevice.id)
        ? [extraTargetDevice, ...devices]
        : devices,
    [devices, extraTargetDevice],
  )
  const onlineDevices = useMemo(
    () => allDevices.filter((d) => d.is_online !== false && d.status !== 'offline'),
    [allDevices],
  )
  const [agentId, setAgentId] = useState(
    defaultAgentId || onlineDevices[0]?.id || allDevices[0]?.id || '',
  )
  const [remoteUser, setRemoteUser] = useState('ops')
  const [name, setName] = useState('')
  const [command, setCommand] = useState('')
  const [tagsRaw, setTagsRaw] = useState('prod')
  const [recordOptOut, setRecordOptOut] = useState(false)
  const [notifyMinSecs, setNotifyMinSecs] = useState('60')
  const [notifyOnNonzero, setNotifyOnNonzero] = useState(true)
  const [submitting, setSubmitting] = useState(false)
  const [submitError, setSubmitError] = useState<string | null>(null)
  const initializedOpenRef = useRef(false)
  const hadSelectedAgentRef = useRef(false)

  useEffect(() => {
    if (!open) {
      initializedOpenRef.current = false
      hadSelectedAgentRef.current = false
      setSubmitError(null)
      return
    }
    if (!initializedOpenRef.current) {
      initializedOpenRef.current = true
      setSubmitError(null)
      const initial = defaultAgentId || onlineDevices[0]?.id || allDevices[0]?.id || ''
      hadSelectedAgentRef.current = Boolean(initial)
      setAgentId(initial)
      return
    }
    setAgentId((prev) => {
      if (prev) {
        // Fail closed: if a chosen target disappears during refresh, clear selection
        // rather than silently redirecting the typed command onto another host.
        return allDevices.some((d) => d.id === prev) ? prev : ''
      }
      if (hadSelectedAgentRef.current) {
        return ''
      }
      const seeded = defaultAgentId || onlineDevices[0]?.id || allDevices[0]?.id || ''
      if (seeded) hadSelectedAgentRef.current = true
      return seeded
    })
  }, [open, defaultAgentId, onlineDevices, allDevices])

  const selectedDevice = useMemo(
    () => allDevices.find((d) => d.id === agentId) ?? null,
    [allDevices, agentId],
  )
  const selectedDeviceOffline = Boolean(
    selectedDevice && (selectedDevice.is_online === false || selectedDevice.status === 'offline'),
  )

  const deviceOptions = useMemo(() => {
    const opts = allDevices.map((d) => ({
      value: d.id,
      label: `${d.display_name || d.name} (${d.overlay_ip || d.id.slice(-6)})${d.is_online === false ? ' · Offline' : ''}`,
    }))
    if (!agentId) {
      return [
        { value: '', label: tr('请选择目标主机…', 'Select a target device…'), disabled: true },
        ...opts,
      ]
    }
    return opts
  }, [agentId, allDevices, tr])

  const formatCreateError = (err: unknown): string => {
    const raw = err instanceof Error ? err.message : String(err ?? '')
    const code =
      err && typeof err === 'object' && typeof (err as { code?: unknown }).code === 'string'
        ? String((err as { code?: unknown }).code)
        : ''
    const lower = `${code} ${raw}`.toLowerCase()
    if (lower.includes('remote_target_unreachable')) {
      return tr(
        `远端目标不可达 (remote_target_unreachable)：无法在所选主机创建会话，未回退到本机。${raw ? ` (${raw})` : ''}`,
        `Remote target unreachable (remote_target_unreachable): cannot open session on the selected device; refusing local fallback.${raw ? ` (${raw})` : ''}`,
      )
    }
    if (lower.includes('remote_target_unsupported')) {
      return tr(
        `远端目标不支持该持久化会话操作 (remote_target_unsupported)：请升级目标节点代理，未回退到本机。${raw ? ` (${raw})` : ''}`,
        `Remote target unsupported (remote_target_unsupported): selected device does not support this durable session operation; refusing local fallback.${raw ? ` (${raw})` : ''}`,
      )
    }
    return raw || tr('创建终端会话失败', 'Failed to open terminal session')
  }

  const handleCreate = async () => {
    if (!agentId) return
    setSubmitting(true)
    setSubmitError(null)
    try {
      await onSubmit({
        agent_id: agentId,
        remote_user: remoteUser.trim() || 'ops',
        name: name.trim() || undefined,
        command: command.trim() || undefined,
        tags: tagsRaw
          .split(',')
          .map((t) => t.trim())
          .filter(Boolean)
          .slice(0, 8),
        initial_cols: 120,
        initial_rows: 34,
        record_opt_out: recordOptOut,
        notify_min_secs: Math.max(0, Number(notifyMinSecs) || 60),
        notify_on_nonzero: notifyOnNonzero,
      })
      onOpenChange(false)
    } catch (err) {
      // Board C P1 #2: keep modal open and surface real remote target errors
      // cleanly — NEVER pretend a failed remote open succeeded locally!
      setSubmitError(formatCreateError(err))
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      testId="modal-new-session"
      title={tr('新建持久化 SSH 会话', 'New Durable SSH Session')}
      description={tr(
        '创建独立于客户端连接的持久化终端会话，支持断线恢复、跨端移交与 MHRec 录制。',
        'Create a durable pty-host terminal session surviving disconnects, cross-device handoff, and MHRec recording.',
      )}
      maxWidth={540}
      footer={
        <>
          <Button variant="secondary" size="sm" onClick={() => onOpenChange(false)}>
            {tr('取消', 'Cancel')}
          </Button>
          <Button
            variant="primary"
            size="sm"
            loading={submitting}
            disabled={!agentId}
            data-testid="modal-new-session-submit"
            onClick={() => void handleCreate()}
          >
            {tr('创建并连接', 'Create & Attach')}
          </Button>
        </>
      }
    >
      <div className="space-y-3.5">
        {submitError && (
          <AlertBanner
            tone="error"
            testId="new-session-error-banner"
            title={tr('无法打开目标主机终端', 'Unable to open remote terminal session')}
          >
            {submitError}
          </AlertBanner>
        )}

        <FormField
          label={tr('目标主机', 'Target Device')}
          hint={
            selectedDeviceOffline
              ? tr(
                  '所选设备当前离线，连接请求将由远端传输拒绝 (remote_target_unreachable) 而不会在本机代跑。',
                  'Selected device is offline; opening will fail with remote_target_unreachable instead of spawning locally.',
                )
              : undefined
          }
        >
          <Select
            value={agentId}
            onChange={(e) => {
              const nextId = e.target.value
              hadSelectedAgentRef.current = Boolean(nextId)
              setAgentId(nextId)
              setSubmitError(null)
            }}
            options={deviceOptions}
            data-testid="new-session-device-select"
          />
        </FormField>

        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <FormField label={tr('远端用户', 'Remote User')}>
            <Input
              value={remoteUser}
              onChange={(e) => setRemoteUser(e.target.value)}
              placeholder="ops / root"
            />
          </FormField>
          <FormField label={tr('会话名称 (可选)', 'Session Name (Optional)')}>
            <Input
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder={tr('例如：release-deploy', 'e.g. release-deploy')}
            />
          </FormField>
        </div>

        <FormField label={tr('初始命令 (留空启动登录 Shell)', 'Initial Command (Blank for Login Shell)')}>
          <Input
            value={command}
            onChange={(e) => setCommand(e.target.value)}
            placeholder="htop / tail -f /var/log/syslog"
            mono
          />
        </FormField>

        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <FormField label={tr('标签 (逗号分隔，最多 8 个)', 'Tags (Comma-separated, max 8)')}>
            <Input
              value={tagsRaw}
              onChange={(e) => setTagsRaw(e.target.value)}
              placeholder="prod, gpu, release"
            />
          </FormField>
          <FormField label={tr('长任务通知阈值 (秒)', 'Long-Task Notify Threshold (s)')}>
            <Input
              type="number"
              min={0}
              value={notifyMinSecs}
              onChange={(e) => setNotifyMinSecs(e.target.value)}
            />
          </FormField>
        </div>

        <div className="space-y-2 rounded-[10px] border border-[var(--mh-hairline)] bg-[var(--mh-surface-subtle)] p-3">
          <div>
            <Switch
              checked={!recordOptOut}
              onCheckedChange={(checked) => setRecordOptOut(!checked)}
              label={tr('启用 MHRec 会话录制', 'Enable MHRec Session Recording')}
            />
            <p className="mt-1 pl-[46px] text-[11px] text-[var(--mh-ink-muted)]">
              {tr(
                '记录终端输出与 OSC 133 命令分块；isvoro-hk 节点强制遵守 0 本地录制预算。',
                'Records terminal output & OSC 133 command blocks; isvoro-hk strictly enforces zero local blob budget.',
              )}
            </p>
          </div>
          <Switch
            checked={notifyOnNonzero}
            onCheckedChange={setNotifyOnNonzero}
            label={tr('非零退出码立即发送系统通知', 'Notify on Non-Zero Exit Code')}
          />
        </div>
      </div>
    </Dialog>
  )
}

// ── 2. Writer Conflict Modal (Handoff / Steal / Watch) ─────────────────────

export interface WriterConflictDialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  conflict: WriterConflictDetail | null
  sessionLabel: string
  onHandoff: () => void
  onSteal: () => void
  onWatch: () => void
}

export function WriterConflictDialog({
  open,
  onOpenChange,
  conflict,
  sessionLabel,
  onHandoff,
  onSteal,
  onWatch,
}: WriterConflictDialogProps) {
  const { tr } = useI18n()
  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      testId="modal-writer-conflict"
      title={tr('写入控制权已被占用 (WriterOccupied)', 'Writer Seat Occupied (WriterOccupied)')}
      description={tr(
        `同一会话「${sessionLabel}」严格保证单写入者（Invariant I1）。请选择移交、强制接管或只读旁观。`,
        `Session "${sessionLabel}" enforces single-writer uniqueness (Invariant I1). Choose Handoff, Steal, or Watch.`,
      )}
      maxWidth={500}
      footer={
        <Button variant="secondary" size="sm" onClick={() => onOpenChange(false)}>
          {tr('取消', 'Cancel')}
        </Button>
      }
    >
      <div className="space-y-3.5">
        {conflict && (
          <div className="rounded-[10px] border border-[var(--mh-hairline)] bg-[var(--mh-surface-subtle)] p-3 text-[12.5px]">
            <div className="grid grid-cols-2 gap-2">
              <div>
                <div className="text-[11px] text-[var(--mh-ink-muted)]">
                  {tr('当前持有设备', 'Current Holder Device')}
                </div>
                <div className="font-semibold text-[var(--mh-ink)]">{conflict.holder_device}</div>
              </div>
              <div>
                <div className="text-[11px] text-[var(--mh-ink-muted)]">
                  {tr('主体账号', 'Principal')}
                </div>
                <div className="truncate font-medium text-[var(--mh-ink)]">
                  {conflict.holder_principal}
                </div>
              </div>
              <div>
                <div className="text-[11px] text-[var(--mh-ink-muted)]">writer_gen</div>
                <div className="mh-mono font-semibold text-[var(--mh-ink)]">
                  gen {conflict.writer_gen}
                </div>
              </div>
              <div>
                <div className="text-[11px] text-[var(--mh-ink-muted)]">
                  {tr('最近活跃', 'Idle Time')}
                </div>
                <div className="mh-mono text-[var(--mh-ink)]">{conflict.idle_secs}s</div>
              </div>
            </div>
          </div>
        )}

        <div className="space-y-2">
          <button
            type="button"
            data-testid="conflict-action-handoff"
            onClick={() => {
              onHandoff()
              onOpenChange(false)
            }}
            className="flex w-full items-start gap-3 rounded-[10px] border border-[var(--mh-border-strong)] bg-[var(--mh-surface)] p-3 text-left transition-colors hover:border-[var(--mh-primary)] hover:bg-[var(--mh-tonal-primary)]/40"
          >
            <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-[var(--mh-primary)]" />
            <div className="min-w-0 flex-1">
              <div className="text-[13px] font-semibold text-[var(--mh-ink)]">
                {tr('平滑移交 (Handoff · 3,000 ms 截止)', 'Graceful Handoff (3,000 ms deadline)')}
              </div>
              <p className="mt-0.5 text-[12px] text-[var(--mh-ink-muted)]">
                {tr(
                  '通知原写入者降级为旁观并通过通用静默屏障（Quiescence Barrier）后平滑接管。',
                  'Notifies incumbent to downgrade to Observer and awaits universal write quiescence before commit.',
                )}
              </p>
            </div>
          </button>

          <button
            type="button"
            data-testid="conflict-action-steal"
            onClick={() => {
              onSteal()
              onOpenChange(false)
            }}
            className="flex w-full items-start gap-3 rounded-[10px] border border-[var(--mh-border-strong)] bg-[var(--mh-surface)] p-3 text-left transition-colors hover:border-[var(--mh-warning)] hover:bg-[var(--mh-tonal-warning)]/40"
          >
            <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-[var(--mh-warning)]" />
            <div className="min-w-0 flex-1">
              <div className="text-[13px] font-semibold text-[var(--mh-ink)]">
                {tr('强制接管 (Steal · 单调递增 writer_gen)', 'Steal Control (Monotonic writer_gen)')}
              </div>
              <p className="mt-0.5 text-[12px] text-[var(--mh-ink-muted)]">
                {tr(
                  '立即撤销旧写入者及其重连预备绑定；若旧系统调用未返回将进入 QuiescencePending 防乱序。',
                  'Immediately revokes incumbent and prepared bindings; fences input as QuiescencePending if OS write is still blocked.',
                )}
              </p>
            </div>
          </button>

          <button
            type="button"
            data-testid="conflict-action-watch"
            onClick={() => {
              onWatch()
              onOpenChange(false)
            }}
            className="flex w-full items-start gap-3 rounded-[10px] border border-[var(--mh-border-strong)] bg-[var(--mh-surface)] p-3 text-left transition-colors hover:bg-[var(--mh-surface-hover)]"
          >
            <Eye className="mt-0.5 h-4 w-4 shrink-0 text-[var(--mh-ink-secondary)]" />
            <div className="min-w-0 flex-1">
              <div className="text-[13px] font-semibold text-[var(--mh-ink)]">
                {tr('以只读观察者加入 (Watch)', 'Join as Read-Only Watcher')}
              </div>
              <p className="mt-0.5 text-[12px] text-[var(--mh-ink-muted)]">
                {tr(
                  '实时查看终端输出（经受限转义净化），绝不修改远端 PTY 尺寸或发送输入。',
                  'Observe live output through restricted escape sanitization without mutating PTY geometry or sending input.',
                )}
              </p>
            </div>
          </button>
        </div>
      </div>
    </Dialog>
  )
}

// ── 3. Kill Confirmation Modal ─────────────────────────────────────────────

export interface KillConfirmDialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  session: SshSessionSummary | null
  onConfirmKill: (force: boolean) => Promise<void>
}

export function KillConfirmDialog({
  open,
  onOpenChange,
  session,
  onConfirmKill,
}: KillConfirmDialogProps) {
  const { tr } = useI18n()
  const [force, setForce] = useState(false)
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    if (open) setForce(false)
  }, [open])

  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      testId="modal-kill-confirm"
      title={tr('终止远端会话进程', 'Terminate Remote Session Process')}
      description={tr(
        '断开客户端或关闭标签页不会结束远端任务；仅在此显式确认后才会终止目标 PTY 进程组。',
        'Closing a tab or disconnecting never kills live sessions (Invariant I9). Only explicit Kill terminates the remote process group.',
      )}
      maxWidth={460}
      footer={
        <>
          <Button variant="secondary" size="sm" onClick={() => onOpenChange(false)}>
            {tr('保留运行', 'Keep Running')}
          </Button>
          <Button
            variant="danger"
            size="sm"
            loading={busy}
            data-testid="modal-kill-confirm-submit"
            onClick={async () => {
              setBusy(true)
              try {
                await onConfirmKill(force)
                onOpenChange(false)
              } finally {
                setBusy(false)
              }
            }}
          >
            {force
              ? tr('强制终止 (SIGKILL)', 'Force Kill (SIGKILL)')
              : tr('终止会话 (SIGTERM)', 'Terminate (SIGTERM)')}
          </Button>
        </>
      }
    >
      {session && (
        <div className="space-y-3">
          <div className="rounded-[10px] border border-[var(--mh-hairline)] bg-[var(--mh-surface-subtle)] p-3 text-[12.5px]">
            <div className="font-semibold text-[var(--mh-ink)]">
              {session.name || session.short_id}{' '}
              <span className="font-normal text-[var(--mh-ink-muted)]">
                ({session.device_name})
              </span>
            </div>
            <div className="mt-1 mh-mono text-[11.5px] text-[var(--mh-ink-secondary)]">
              {session.fg_process || 'shell'} · {session.cwd || '~'}
            </div>
          </div>

          <div>
            <Switch
              checked={force}
              onCheckedChange={setForce}
              label={tr('强制发送 SIGKILL (无优雅退出清理)', 'Send SIGKILL immediately (skip graceful cleanup)')}
            />
            <p className="mt-1 pl-[46px] text-[11px] text-[var(--mh-ink-muted)]">
              {tr(
                '仅当进程忽略 SIGTERM 或卡死时开启。',
                'Use only if the process ignores SIGTERM or is unresponsive.',
              )}
            </p>
          </div>
        </div>
      )}
    </Dialog>
  )
}

// ── 4. Export Recording Modal (.cast / .mhrec) ─────────────────────────────

export interface ExportRecordingDialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  session: SshSessionSummary | null
  onExport: (format: 'cast' | 'mhrec') => Promise<RecordingExportResult>
}

export function ExportRecordingDialog({
  open,
  onOpenChange,
  session,
  onExport,
}: ExportRecordingDialogProps) {
  const { tr } = useI18n()
  const [format, setFormat] = useState<'cast' | 'mhrec'>('cast')
  const [loading, setLoading] = useState(false)
  const [result, setResult] = useState<RecordingExportResult | null>(null)
  const [copied, setCopied] = useState(false)

  useEffect(() => {
    if (open) {
      setResult(null)
      setCopied(false)
    }
  }, [open])

  const nonUtf8 = session?.recording_manifest.non_utf8_replacements ?? 0
  const gapsCount = session?.recording_manifest.compaction_gaps.length ?? 0

  const handleGenerate = async () => {
    setLoading(true)
    try {
      const res = await onExport(format)
      setResult(res)
    } finally {
      setLoading(false)
    }
  }

  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      testId="modal-export-recording"
      title={tr('导出会话录制文件', 'Export Session Recording')}
      description={tr(
        '选择通用 Asciicast (.cast) 或字节精确保留 CompactionGap 的原生 MHRec (.mhrec) 归档格式。',
        'Export as portable Asciicast (.cast) or byte-exact native MHRec (.mhrec) preserving CompactionGap offsets.',
      )}
      maxWidth={540}
      footer={
        <>
          <Button variant="secondary" size="sm" onClick={() => onOpenChange(false)}>
            {tr('关闭', 'Close')}
          </Button>
          <Button
            variant="primary"
            size="sm"
            loading={loading}
            icon={<Download className="h-3.5 w-3.5" />}
            data-testid="modal-export-generate"
            onClick={() => void handleGenerate()}
          >
            {tr(`生成 .${format} 导出`, `Generate .${format} Export`)}
          </Button>
        </>
      }
    >
      <div className="space-y-3.5">
        <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
          <button
            type="button"
            data-testid="export-format-cast"
            onClick={() => setFormat('cast')}
            className={cn(
              'rounded-[10px] border p-3 text-left transition-colors',
              format === 'cast'
                ? 'border-[var(--mh-primary)] bg-[var(--mh-tonal-primary)]/50'
                : 'border-[var(--mh-border-strong)] bg-[var(--mh-surface)] hover:bg-[var(--mh-surface-hover)]',
            )}
          >
            <div className="flex items-center justify-between">
              <span className="text-[13px] font-semibold text-[var(--mh-ink)]">Asciicast (.cast)</span>
              <Badge tone="primary" size="xs">UTF-8</Badge>
            </div>
            <p className="mt-1 text-[11.5px] text-[var(--mh-ink-muted)]">
              {tr('兼容 asciinema 与通用回放器；非 UTF-8 字节以 U+FFFD 替换并报告计数。', 'Compatible with asciinema players; replaces non-UTF-8 bytes with U+FFFD and reports count.')}
            </p>
          </button>

          <button
            type="button"
            data-testid="export-format-mhrec"
            onClick={() => setFormat('mhrec')}
            className={cn(
              'rounded-[10px] border p-3 text-left transition-colors',
              format === 'mhrec'
                ? 'border-[var(--mh-primary)] bg-[var(--mh-tonal-primary)]/50'
                : 'border-[var(--mh-border-strong)] bg-[var(--mh-surface)] hover:bg-[var(--mh-surface-hover)]',
            )}
          >
            <div className="flex items-center justify-between">
              <span className="text-[13px] font-semibold text-[var(--mh-ink)]">MHRec (.mhrec)</span>
              <Badge tone="success" size="xs">{tr('字节精确', 'Byte-Exact')}</Badge>
            </div>
            <p className="mt-1 text-[11.5px] text-[var(--mh-ink-muted)]">
              {tr('独立 CRC32C Zstd 帧，原样保留原始偏移量与 CompactionGap 标记。', 'CRC32C framed archive preserving raw byte offsets and CompactionGap markers.')}
            </p>
          </button>
        </div>

        {format === 'cast' && (
          <AlertBanner
            tone={nonUtf8 > 0 ? 'warning' : 'info'}
            testId="export-utf8-notice"
            title={
              nonUtf8 > 0
                ? tr(`UTF-8 编码提示：检测到 ${nonUtf8} 处非 UTF-8 字节`, `UTF-8 Loss Notice: ${nonUtf8} non-UTF-8 replacements`)
                : tr('UTF-8 编码校验：0 处 U+FFFD 替换损失', 'UTF-8 Verification: 0 U+FFFD replacements')
            }
          >
            {tr(
              'Asciicast 文本格式仅支持 UTF-8；如需保留完整原始二进制字节流，请选择 .mhrec 格式。',
              'Asciicast text format requires UTF-8; use .mhrec to retain exact raw binary bytes without replacement.',
            )}
            {gapsCount > 0 &&
              ` · ${tr(`包含 ${gapsCount} 处轮转压缩缺口 (CompactionGap)`, `Includes ${gapsCount} CompactionGap marker(s)`)}`}
          </AlertBanner>
        )}

        {result && (
          <div
            data-testid="export-result-box"
            className="rounded-[10px] border border-[var(--mh-hairline)] bg-[var(--mh-surface-subtle)] p-3"
          >
            <div className="flex items-center justify-between gap-2">
              <span className="truncate mh-mono text-[12px] font-semibold text-[var(--mh-ink)]">
                {result.filename} ({formatBytes(result.byte_length)})
              </span>
              <Button
                size="xs"
                variant="secondary"
                icon={copied ? <Check className="h-3 w-3 text-[var(--mh-success)]" /> : <Copy className="h-3 w-3" />}
                onClick={() => {
                  void navigator.clipboard?.writeText(result.content_text)
                  setCopied(true)
                }}
              >
                {copied ? tr('已复制', 'Copied') : tr('复制内容', 'Copy')}
              </Button>
            </div>
            <pre className="mt-2 max-h-36 overflow-auto rounded-[8px] bg-[#111216] p-2.5 text-[11px] text-white/85 mh-mono">
              {result.content_text.slice(0, 800)}
            </pre>
          </div>
        )}
      </div>
    </Dialog>
  )
}

// ── 5. Session Inspector Drawer (5-Axis Caps, Tree, Provenance, Latency) ──

function persistenceTone(verdict: PersistenceAxisVerdict): BadgeTone {
  if (verdict === 'yes') return 'success'
  if (verdict === 'degraded') return 'warning'
  if (verdict === 'no') return 'neutral'
  return 'neutral'
}

export interface SessionInspectorDrawerProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  session: SshSessionSummary | null
  onTogglePin: (pinned: boolean) => void
  onOpenExport: () => void
}

export function SessionInspectorDrawer({
  open,
  onOpenChange,
  session,
  onTogglePin,
  onOpenExport,
}: SessionInspectorDrawerProps) {
  const { tr } = useI18n()
  return (
    <Drawer
      open={open}
      onOpenChange={onOpenChange}
      width={456}
      testId="drawer-session-inspector"
      title={
        session
          ? `${session.name || session.short_id} · ${session.device_name}`
          : tr('会话详情', 'Session Inspector')
      }
      subtitle={
        session
          ? `${session.remote_user}@${session.device_name} · ${session.cwd || '~'}`
          : undefined
      }
      headerActions={
        session && (
          <Button
            size="xs"
            variant={session.pinned ? 'tonal' : 'secondary'}
            icon={<Pin className="h-3 w-3" />}
            onClick={() => onTogglePin(!session.pinned)}
          >
            {session.pinned ? tr('已固定', 'Pinned') : tr('固定', 'Pin')}
          </Button>
        )
      }
    >
      {session ? (
        <div className="space-y-4">
          {/* 3-Split Latency Telemetry */}
          <Card padding="sm" data-testid="inspector-latency-card">
            <div className="mb-2 flex items-center justify-between">
              <span className="text-[11.5px] font-semibold uppercase tracking-[0.04em] text-[var(--mh-ink-muted)]">
                {tr('三段式端到端延迟遥测', '3-Split Latency Telemetry')}
              </span>
              <Badge tone="primary" size="xs" mono>
                {session.carrier_kind.toUpperCase()}
              </Badge>
            </div>
            <div className="grid grid-cols-3 gap-2">
              <div className="rounded-[8px] bg-[var(--mh-surface-subtle)] p-2.5">
                <div className="text-[10.5px] text-[var(--mh-ink-muted)]">local_sched_ms</div>
                <div className="mt-0.5 mh-mono text-[14px] font-semibold text-[var(--mh-ink)]">
                  {session.latency.local_sched_ms !== null
                    ? `${session.latency.local_sched_ms.toFixed(1)} ms`
                    : '—'}
                </div>
              </div>
              <div className="rounded-[8px] bg-[var(--mh-surface-subtle)] p-2.5">
                <div className="text-[10.5px] text-[var(--mh-ink-muted)]">transport_rtt_ms</div>
                <div className="mt-0.5 mh-mono text-[14px] font-semibold text-[var(--mh-ink)]">
                  {session.latency.transport_rtt_ms !== null
                    ? `${session.latency.transport_rtt_ms.toFixed(1)} ms`
                    : '—'}
                </div>
              </div>
              <div className="rounded-[8px] bg-[var(--mh-surface-subtle)] p-2.5">
                <div className="text-[10.5px] text-[var(--mh-ink-muted)]">pty_commit_ms</div>
                <div className="mt-0.5 mh-mono text-[14px] font-semibold text-[var(--mh-ink)]">
                  {session.latency.pty_commit_ms !== null
                    ? `${session.latency.pty_commit_ms.toFixed(1)} ms`
                    : '—'}
                </div>
              </div>
            </div>
          </Card>

          {/* 5-Axis Persistence Capabilities */}
          <Card padding="sm" data-testid="inspector-persistence-card">
            <div className="mb-2 flex items-center gap-1.5">
              <Shield className="h-3.5 w-3.5 text-[var(--mh-primary)]" />
              <span className="text-[11.5px] font-semibold uppercase tracking-[0.04em] text-[var(--mh-ink-muted)]">
                {tr('五维持久化生存能力 (PersistenceCapabilities)', '5-Axis Persistence Capabilities')}
              </span>
            </div>
            <div className="divide-y divide-[var(--mh-hairline-subtle)] text-[12.5px]">
              {(
                [
                  [tr('守护进程重启存活', 'Survives Daemon Restart'), session.persistence_caps.survives_daemon_restart],
                  [tr('软件包升级存活', 'Survives Package Upgrade'), session.persistence_caps.survives_package_upgrade],
                  [tr('用户注销存活', 'Survives User Logout'), session.persistence_caps.survives_user_logout],
                  [tr('宿主机崩溃存活', 'Survives Host Crash'), session.persistence_caps.survives_host_crash],
                  [tr('宿主机重启存活', 'Survives Host Reboot'), session.persistence_caps.survives_reboot],
                ] as const
              ).map(([label, verdict]) => (
                <div key={label} className="flex items-center justify-between py-1.5">
                  <span className="text-[var(--mh-ink-secondary)]">{label}</span>
                  <Badge tone={persistenceTone(verdict)} size="xs" mono>
                    {verdict}
                  </Badge>
                </div>
              ))}
            </div>
            {session.persistence_caps.detail && (
              <p className="mt-2 rounded-[7px] bg-[var(--mh-surface-subtle)] px-2.5 py-1.5 text-[11.5px] text-[var(--mh-ink-muted)]">
                {session.persistence_caps.detail}
              </p>
            )}
          </Card>

          {/* Live Process Tree */}
          <Card padding="sm" data-testid="inspector-process-tree">
            <div className="mb-2 flex items-center gap-1.5">
              <Cpu className="h-3.5 w-3.5 text-[var(--mh-primary)]" />
              <span className="text-[11.5px] font-semibold uppercase tracking-[0.04em] text-[var(--mh-ink-muted)]">
                {tr('远端进程树', 'Process Tree')}
              </span>
            </div>
            {session.process_tree.length === 0 ? (
              <div className="text-[12px] text-[var(--mh-ink-muted)]">
                {tr('会话已结束，无活跃子进程。', 'No live processes (session exited).')}
              </div>
            ) : (
              <div className="space-y-1.5">
                {session.process_tree.map((proc, idx) => (
                  <div
                    key={proc.pid}
                    className="rounded-[8px] bg-[var(--mh-surface-subtle)] px-2.5 py-2 text-[11.5px]"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="truncate mh-mono font-semibold text-[var(--mh-ink)]">
                        {idx > 0 ? '└─ ' : ''}
                        {proc.name} (pid {proc.pid})
                      </span>
                      <span className="shrink-0 mh-mono text-[11px] text-[var(--mh-ink-muted)]">
                        {proc.cpu_pct.toFixed(1)}% · {proc.rss_mb} MiB
                      </span>
                    </div>
                    <div className="mt-0.5 truncate mh-mono text-[11px] text-[var(--mh-ink-muted)]">
                      {proc.cmdline}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </Card>

          {/* Provenance Command Blocks */}
          <Card padding="sm" data-testid="inspector-command-blocks">
            <div className="mb-2 flex items-center justify-between">
              <span className="text-[11.5px] font-semibold uppercase tracking-[0.04em] text-[var(--mh-ink-muted)]">
                {tr('命令分块与来源溯源 (Command Blocks)', 'Provenance Command Blocks')}
              </span>
              <Badge tone="neutral" size="xs" mono>
                {session.command_blocks.length}
              </Badge>
            </div>
            {session.command_blocks.length === 0 ? (
              <div className="text-[12px] text-[var(--mh-ink-muted)]">
                {tr('尚无已记录命令分块。', 'No command blocks recorded yet.')}
              </div>
            ) : (
              <div className="space-y-2">
                {session.command_blocks.map((blk) => (
                  <div
                    key={blk.block_id}
                    className="rounded-[8px] border border-[var(--mh-hairline)] bg-[var(--mh-surface-subtle)] p-2.5"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-1.5">
                      <div className="flex items-center gap-1">
                        <Badge
                          tone={blk.provenance === 'ShellReported' ? 'success' : 'neutral'}
                          size="xs"
                        >
                          {blk.provenance}
                        </Badge>
                        <Badge tone="neutral" size="xs">
                          {blk.confidence}
                        </Badge>
                      </div>
                      <Badge
                        tone={
                          blk.exit_code === null
                            ? 'primary'
                            : blk.exit_code === 0
                              ? 'success'
                              : 'error'
                        }
                        size="xs"
                        mono
                      >
                        {blk.exit_code === null ? tr('运行中', 'running') : `exit ${blk.exit_code}`}
                      </Badge>
                    </div>
                    <div className="mt-1.5 break-all mh-mono text-[11.5px] text-[var(--mh-ink)]">
                      {blk.command_text ?? tr('(未报告命令文本)', '(command text unavailable)')}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </Card>

          {/* Recording Manifest Summary */}
          <Card padding="sm" data-testid="inspector-recording-manifest">
            <div className="mb-2 flex items-center justify-between">
              <span className="text-[11.5px] font-semibold uppercase tracking-[0.04em] text-[var(--mh-ink-muted)]">
                {tr('MHRec 录制清单', 'MHRec Recording Manifest')}
              </span>
              <Button
                size="xs"
                variant="secondary"
                icon={<Download className="h-3 w-3" />}
                disabled={session.recording_manifest.recording_state === 'unavailable'}
                onClick={onOpenExport}
              >
                {tr('导出', 'Export')}
              </Button>
            </div>
            <div className="grid grid-cols-2 gap-2 text-[12px]">
              <div>
                <span className="text-[var(--mh-ink-muted)]">{tr('状态', 'State')}: </span>
                <span className="mh-mono font-medium text-[var(--mh-ink)]">
                  {session.recording_manifest.recording_state}
                </span>
              </div>
              <div>
                <span className="text-[var(--mh-ink-muted)]">{tr('体积', 'Size')}: </span>
                <span className="mh-mono font-medium text-[var(--mh-ink)]">
                  {formatBytes(session.recording_manifest.total_bytes)}
                </span>
              </div>
              <div>
                <span className="text-[var(--mh-ink-muted)]">{tr('保留区间', 'Ranges')}: </span>
                <span className="mh-mono text-[var(--mh-ink)]">
                  {session.recording_manifest.retained_ranges.length}
                </span>
              </div>
              <div>
                <span className="text-[var(--mh-ink-muted)]">CompactionGap: </span>
                <span className="mh-mono text-[var(--mh-ink)]">
                  {session.recording_manifest.compaction_gaps.length}
                </span>
              </div>
            </div>
            {session.recording_manifest.unavailable_reason && (
              <div className="mt-2 rounded-[7px] bg-[var(--mh-tonal-warning)] px-2.5 py-1.5 text-[11.5px] text-[var(--mh-warning-ink)]">
                {session.recording_manifest.unavailable_reason}
              </div>
            )}
          </Card>
        </div>
      ) : null}
    </Drawer>
  )
}

// ── 6. Snippets Drawer ─────────────────────────────────────────────────────

export interface SnippetsDrawerProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  snippets: ExecSnippet[]
  onUseSnippet: (snippet: ExecSnippet) => void
  onSaveSnippet: (snippet: Omit<ExecSnippet, 'id' | 'updated_at_ms'>) => Promise<void>
  onDeleteSnippet: (snippetId: string) => Promise<void>
}

function snippetModeTone(mode: SnippetExecutionMode): BadgeTone {
  if (mode === 'Argv') return 'success'
  if (mode === 'ShellTyped') return 'primary'
  return 'warning'
}

export function SnippetsDrawer({
  open,
  onOpenChange,
  snippets,
  onUseSnippet,
  onSaveSnippet,
  onDeleteSnippet,
}: SnippetsDrawerProps) {
  const { tr } = useI18n()
  const [creating, setCreating] = useState(false)
  const [name, setName] = useState('')
  const [desc, setDesc] = useState('')
  const [mode, setMode] = useState<SnippetExecutionMode>('Argv')
  const [template, setTemplate] = useState('')
  const [saving, setSaving] = useState(false)

  const handleSave = async () => {
    if (!name.trim() || !template.trim()) return
    setSaving(true)
    try {
      await onSaveSnippet({
        name: name.trim(),
        description: desc.trim() || tr('自定义指令模板', 'Custom command snippet'),
        execution_mode: mode,
        command_template: template.trim(),
        tags: ['custom'],
        params: [],
        timeout_secs: 60,
      })
      setName('')
      setDesc('')
      setTemplate('')
      setCreating(false)
    } finally {
      setSaving(false)
    }
  }

  return (
    <Drawer
      open={open}
      onOpenChange={onOpenChange}
      width={460}
      testId="drawer-snippets"
      title={tr('类型化指令库 (Typed Snippets)', 'Typed Command Snippets')}
      subtitle={tr(
        '支持 Argv 无 Shell 解析、ShellTyped 绑定环境变量与 RawShellTemplate 高级管道。',
        'Supports zero-shell Argv, ShellTyped env bindings, and RawShellTemplate pipelines.',
      )}
      headerActions={
        <Button
          size="xs"
          variant="primary"
          icon={<Plus className="h-3.5 w-3.5" />}
          onClick={() => setCreating((prev) => !prev)}
        >
          {tr('新建', 'New')}
        </Button>
      }
    >
      <div className="space-y-3">
        {creating && (
          <Card padding="sm" className="space-y-2.5">
            <FormField label={tr('名称', 'Name')}>
              <Input
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder={tr('例如：重启服务', 'e.g. Restart Unit')}
              />
            </FormField>
            <FormField label={tr('执行模式', 'Execution Mode')}>
              <Select
                value={mode}
                onChange={(e) => setMode(e.target.value as SnippetExecutionMode)}
                options={[
                  { value: 'Argv', label: 'Argv (Direct exec, zero shell parsing)' },
                  { value: 'ShellTyped', label: 'ShellTyped (Validated env / positional args)' },
                  { value: 'RawShellTemplate', label: 'RawShellTemplate (Advanced opt-in)' },
                ]}
              />
            </FormField>
            <FormField label={tr('命令模板', 'Command Template')}>
              <Textarea
                value={template}
                onChange={(e) => setTemplate(e.target.value)}
                placeholder="systemctl status {{unit}}"
                rows={3}
                mono
              />
            </FormField>
            <FormField label={tr('说明', 'Description')}>
              <Input
                value={desc}
                onChange={(e) => setDesc(e.target.value)}
              />
            </FormField>
            <div className="flex justify-end gap-2">
              <Button size="xs" variant="secondary" onClick={() => setCreating(false)}>
                {tr('取消', 'Cancel')}
              </Button>
              <Button size="xs" variant="primary" loading={saving} onClick={() => void handleSave()}>
                {tr('保存指令', 'Save Snippet')}
              </Button>
            </div>
          </Card>
        )}

        {snippets.length === 0 ? (
          <EmptyState
            testId="empty-snippets"
            icon={<FileCode2 className="h-5 w-5" />}
            title={tr('暂无已保存指令模板', 'No saved snippets yet')}
            description={tr(
              '创建类型化 Argv / ShellTyped 指令，支持参数校验与 15 分钟加密凭据隔离。',
              'Create typed Argv or ShellTyped snippets with parameter validation and encrypted 15m secret isolation.',
            )}
            action={
              <Button size="sm" variant="primary" onClick={() => setCreating(true)}>
                {tr('创建首个指令', 'Create First Snippet')}
              </Button>
            }
          />
        ) : (
          <div className="space-y-2.5">
            {snippets.map((snip) => {
              const hasSecret = snip.params.some((p) => p.param_type === 'secret')
              return (
                <Card
                  key={snip.id}
                  padding="sm"
                  data-testid={`snippet-card-${snip.id}`}
                  className="space-y-2"
                >
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="text-[13px] font-semibold text-[var(--mh-ink)]">
                          {snip.name}
                        </span>
                        <Badge tone={snippetModeTone(snip.execution_mode)} size="xs" mono>
                          {snip.execution_mode}
                        </Badge>
                        {hasSecret && (
                          <Badge tone="warning" size="xs">
                            <Lock className="h-2.5 w-2.5" />
                            {tr('含加密密钥参数', 'Secret Param')}
                          </Badge>
                        )}
                      </div>
                      <p className="mt-0.5 text-[11.5px] text-[var(--mh-ink-muted)]">
                        {snip.description}
                      </p>
                    </div>
                    <button
                      type="button"
                      aria-label={tr('删除指令', 'Delete snippet')}
                      onClick={() => void onDeleteSnippet(snip.id)}
                      className="flex h-7 w-7 shrink-0 items-center justify-center rounded-[7px] text-[var(--mh-ink-muted)] hover:bg-[var(--mh-tonal-error)] hover:text-[var(--mh-error)]"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </div>

                  <pre className="overflow-x-auto rounded-[8px] bg-[var(--mh-surface-subtle)] px-2.5 py-2 text-[11.5px] text-[var(--mh-ink)] mh-mono">
                    {snip.command_template}
                  </pre>

                  <div className="flex items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-1">
                      {snip.params.map((p) => (
                        <Badge
                          key={p.name}
                          tone={p.param_type === 'secret' ? 'warning' : 'neutral'}
                          size="xs"
                          mono
                        >
                          {`{{${p.name}}}:${p.param_type}`}
                        </Badge>
                      ))}
                    </div>
                    <Button
                      size="xs"
                      variant="tonal"
                      data-testid={`snippet-use-${snip.id}`}
                      icon={<Code2 className="h-3 w-3" />}
                      onClick={() => onUseSnippet(snip)}
                    >
                      {snip.params.length > 0
                        ? tr('填写参数并载入', 'Fill Params')
                        : tr('载入编辑器', 'Load')}
                    </Button>
                  </div>
                </Card>
              )
            })}
          </div>
        )}
      </div>
    </Drawer>
  )
}

// ── 7. Typed {{param}} Form Modal (with Secret Redaction Badge) ────────────

export interface SnippetParamFormDialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  snippet: ExecSnippet | null
  onApply: (payload: {
    snippet: ExecSnippet
    renderedCommand: string
    publicParams: Record<string, string>
    secretParams: Record<string, string>
  }) => void
}

export function SnippetParamFormDialog({
  open,
  onOpenChange,
  snippet,
  onApply,
}: SnippetParamFormDialogProps) {
  const { tr } = useI18n()
  const [values, setValues] = useState<Record<string, string>>({})

  useEffect(() => {
    if (!snippet) return
    const next: Record<string, string> = {}
    for (const p of snippet.params) {
      next[p.name] = p.default_value ?? (p.param_type === 'enum' ? (p.enum_options?.[0] ?? '') : '')
    }
    setValues(next)
  }, [snippet, open])

  const hasSecret = Boolean(snippet?.params.some((p) => p.param_type === 'secret'))
  const missingRequired = Boolean(
    snippet?.params.some((p) => p.required && !(values[p.name] ?? '').trim()),
  )

  const handleApply = () => {
    if (!snippet) return
    const publicParams: Record<string, string> = {}
    const secretParams: Record<string, string> = {}
    let rendered = snippet.command_template
    for (const p of snippet.params) {
      const val = (values[p.name] ?? '').trim()
      if (p.param_type === 'secret') {
        secretParams[p.name] = val
        rendered = rendered.replaceAll(`{{${p.name}}}`, '[REDACTED]')
      } else {
        publicParams[p.name] = val
        rendered = rendered.replaceAll(`{{${p.name}}}`, val)
      }
    }
    onApply({ snippet, renderedCommand: rendered, publicParams, secretParams })
    onOpenChange(false)
  }

  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      testId="modal-snippet-params"
      title={
        snippet ? tr(`参数配置 · ${snippet.name}`, `Parameters · ${snippet.name}`) : tr('参数配置', 'Parameters')
      }
      description={snippet?.description}
      maxWidth={520}
      footer={
        <>
          <Button variant="secondary" size="sm" onClick={() => onOpenChange(false)}>
            {tr('取消', 'Cancel')}
          </Button>
          <Button
            variant="primary"
            size="sm"
            disabled={missingRequired}
            data-testid="modal-snippet-params-apply"
            onClick={handleApply}
          >
            {tr('应用到执行编辑器', 'Apply to Exec Editor')}
          </Button>
        </>
      }
    >
      {snippet && (
        <div className="space-y-3.5">
          <div className="flex flex-wrap items-center gap-2">
            <Badge tone={snippetModeTone(snippet.execution_mode)} size="xs" mono>
              {snippet.execution_mode}
            </Badge>
            {hasSecret && (
              <Badge tone="warning" size="xs" data-testid="secret-redaction-badge">
                <KeyRound className="h-3 w-3" />
                {tr('密钥脱敏保护 · AES-256-GCM · 15m TTL · 绝不落日志', 'Secret Redacted · AES-256-GCM · 15m TTL · Never Logged')}
              </Badge>
            )}
          </div>

          <div className="space-y-3">
            {snippet.params.map((param) => {
              const val = values[param.name] ?? ''
              if (param.param_type === 'enum' && param.enum_options) {
                return (
                  <FormField key={param.name} label={`${param.label} ({{${param.name}}})`}>
                    <Select
                      value={val}
                      onChange={(e) =>
                        setValues((prev) => ({ ...prev, [param.name]: e.target.value }))
                      }
                      options={param.enum_options.map((o) => ({ value: o, label: o }))}
                    />
                  </FormField>
                )
              }
              return (
                <FormField
                  key={param.name}
                  label={
                    param.param_type === 'secret'
                      ? `${param.label} · ${tr('加密密钥 (Redacted)', 'Secret (Redacted)')}`
                      : `${param.label} ({{${param.name}}})`
                  }
                  hint={param.description}
                >
                  <Input
                    type={
                      param.param_type === 'secret'
                        ? 'password'
                        : param.param_type === 'integer'
                          ? 'number'
                          : 'text'
                    }
                    value={val}
                    onChange={(e) =>
                      setValues((prev) => ({ ...prev, [param.name]: e.target.value }))
                    }
                    placeholder={
                      param.param_type === 'secret'
                        ? tr('输入短期密钥（执行完毕即清零）', 'Enter secret (zeroized upon completion)')
                        : param.default_value
                    }
                  />
                </FormField>
              )
            })}
          </div>
        </div>
      )}
    </Dialog>
  )
}

// ── 8. On-Demand Peek Preview Card Modal ───────────────────────────────────

export interface PeekPreviewDialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  preview: SessionPeekPreview | null
  session: SshSessionSummary | null
  onAttach: () => void
}

export function PeekPreviewDialog({
  open,
  onOpenChange,
  preview,
  session,
  onAttach,
}: PeekPreviewDialogProps) {
  const { tr } = useI18n()
  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      testId="modal-peek-preview"
      title={
        session
          ? tr(`按需预览 · ${session.name || session.short_id}`, `On-Demand Peek · ${session.name || session.short_id}`)
          : tr('按需预览', 'On-Demand Peek')
      }
      description={tr(
        '零常驻背景缩略图开销；仅在您点击时抓取最近终端快照，绝不影响写入者。',
        'Zero background thumbnail overhead; captures a read-only viewport snapshot on demand without disturbing the active writer.',
      )}
      maxWidth={560}
      footer={
        <>
          <Button variant="secondary" size="sm" onClick={() => onOpenChange(false)}>
            {tr('关闭', 'Close')}
          </Button>
          <Button
            variant="primary"
            size="sm"
            icon={<TerminalSquare className="h-3.5 w-3.5" />}
            onClick={() => {
              onAttach()
              onOpenChange(false)
            }}
          >
            {tr('打开完整终端', 'Open in Workbench')}
          </Button>
        </>
      }
    >
      {preview && session && (
        <div className="space-y-2.5">
          <div className="flex flex-wrap items-center gap-2 text-[12px]">
            <Badge tone="neutral" size="xs">
              <OsIcon os={session.device_os} size={12} />
              {session.device_name}
            </Badge>
            <Badge tone="primary" size="xs" mono>
              <FolderOpen className="h-3 w-3" />
              {preview.cwd ?? '~'}
            </Badge>
            {preview.fg_process && (
              <Badge tone="success" size="xs" mono>
                <Zap className="h-3 w-3" />
                {preview.fg_process}
              </Badge>
            )}
            <Badge tone="neutral" size="xs" mono>
              {preview.cols}×{preview.rows}
            </Badge>
          </div>
          <pre className="overflow-x-auto rounded-[10px] border border-white/10 bg-[#111216] p-3 text-[12px] leading-relaxed text-[#e5e7eb] mh-mono">
            {preview.lines.join('\n') || tr('(暂无输出)', '(no recent output)')}
          </pre>
        </div>
      )}
    </Dialog>
  )
}
