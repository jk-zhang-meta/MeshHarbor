// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
/**
 * GPU Cluster Monitor for MeshHarbor 9.0.0 Desktop UI.
 *
 * Signature visual: Sequoia rack-bay host cards with thick 20px nvitop-style
 * dual-layer clipped bars (WCAG AA >= 4.5:1 in Light & Dark modes) and aligned
 * monospace tree-branch (`├─` / `└─`) process sub-rows underneath busy GPUs.
 * Live 3s polling automatically pauses when the window is hidden or user-paused.
 */
import { useDeferredValue, useEffect, useMemo, useRef, useState, useTransition } from 'react'
import { useQuery } from '@tanstack/react-query'
import {
  Activity,
  AlertTriangle,
  Check,
  Copy,
  Cpu,
  ExternalLink,
  Fan,
  Pause,
  Play,
  RefreshCw,
  RotateCcw,
  Server,
  Terminal,
  TerminalSquare,
  Thermometer,
  Users,
  Zap,
} from 'lucide-react'
import {
  desktopApi,
  queryKeys,
  useAccountEpoch,
  useDocumentVisible,
  type GpuCardView,
  type GpuHostView,
  type GpuProc,
  type GpuRange,
  type GpuUserRow,
} from '@/platform'
import {
  AlertBanner,
  Badge,
  Button,
  Card,
  EmptyState,
  LoadingShell,
  OsIcon,
  PageHeader,
  PresencePill,
  SearchInput,
  SegmentedControl,
  TabBar,
  useToast,
  type BadgeTone,
  type PresenceStatus,
  type SegmentedOption,
  type TabBarItem,
} from '@/design-system'
import {
  cardExportCmd,
  cardHasFault,
  cardHasWarning,
  cardRuntimeKind,
  computeGpuFleetSummary,
  formatBytes,
  formatRelativeTime,
  hostHasFault,
} from '@/lib/format'
import { useI18n } from '@/lib/i18n'
import { cn } from '@/lib/cn'
import { useOptionalDesktopRouter } from '@/app/RouterContext'
import { formatHashUrl } from '@/app/routes'

type GpuTab = 'cluster' | 'users'
type KpiFilter = 'all' | 'free' | 'busy' | 'fault' | 'online'
type BarTone = 'emerald' | 'blue' | 'amber' | 'crimson' | 'indigo'

// WCAG AA >= 5.0:1 against pure #ffffff text in both Light and Dark themes.
const BAR_FILL_BG: Record<BarTone, string> = {
  emerald: 'bg-[#1e7e34]',
  blue: 'bg-[#0066d6]',
  amber: 'bg-[#a65b00]',
  crimson: 'bg-[#c40014]',
  indigo: 'bg-[#5850c8]',
}

async function copyTextToClipboard(text: string): Promise<boolean> {
  try {
    if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text)
      return true
    }
  } catch {
    /* fallback below */
  }
  if (typeof document === 'undefined') return false
  try {
    const el = document.createElement('textarea')
    el.value = text
    el.setAttribute('readonly', '')
    el.style.position = 'fixed'
    el.style.opacity = '0'
    document.body.appendChild(el)
    el.select()
    const ok = document.execCommand('copy')
    document.body.removeChild(el)
    return ok
  } catch {
    return false
  }
}

function clampPct(value: number | null | undefined): number {
  if (value === null || value === undefined || !Number.isFinite(value)) return 0
  return Math.max(0, Math.min(100, value))
}

function formatMbCompact(mb: number | null | undefined): string {
  if (mb === null || mb === undefined || !Number.isFinite(mb) || mb < 0) return '—'
  if (mb >= 1024) return `${(mb / 1024).toFixed(1)} GiB`
  return `${Math.round(mb)} MiB`
}

function formatMbPair(
  usedMb: number | null | undefined,
  totalMb: number | null | undefined,
): string {
  if (
    usedMb === null ||
    usedMb === undefined ||
    !Number.isFinite(usedMb) ||
    totalMb === null ||
    totalMb === undefined ||
    !Number.isFinite(totalMb) ||
    totalMb <= 0
  ) {
    return '—'
  }
  if (totalMb >= 1024) {
    return `${(usedMb / 1024).toFixed(1)}/${(totalMb / 1024).toFixed(1)}G`
  }
  return `${Math.round(usedMb)}/${Math.round(totalMb)}M`
}

function formatDurationFromTimestamp(
  ts: number | null | undefined,
  nowMs: number,
  isZh: boolean,
): string | null {
  if (ts === null || ts === undefined || !Number.isFinite(ts) || ts <= 0) return null
  const ms = ts < 100_000_000_000 ? ts * 1000 : ts
  const diffSec = Math.max(0, Math.floor((nowMs - ms) / 1000))
  if (diffSec < 60) return isZh ? `${diffSec}秒` : `${diffSec}s`
  const mins = Math.floor(diffSec / 60)
  if (mins < 60) return isZh ? `${mins}分` : `${mins}m`
  const hours = Math.floor(mins / 60)
  const remMins = mins % 60
  if (hours < 24) {
    return remMins > 0
      ? isZh
        ? `${hours}时${remMins}分`
        : `${hours}h${remMins}m`
      : isZh
        ? `${hours}时`
        : `${hours}h`
  }
  const days = Math.floor(hours / 24)
  const remHours = hours % 24
  return remHours > 0
    ? isZh
      ? `${days}天${remHours}时`
      : `${days}d${remHours}h`
    : isZh
      ? `${days}天`
      : `${days}d`
}

function compactGpuModelName(raw: string | null | undefined): string {
  if (!raw) return 'GPU'
  return raw
    .replace(/^NVIDIA\s+/i, '')
    .replace(/^AMD\s+Instinct\s+/i, 'Instinct ')
    .replace(/^Huawei\s+/i, '')
    .trim()
}

function isCardFreeNow(host: GpuHostView, card: GpuCardView): boolean {
  if (!host.is_online || host.freshness !== 'fresh' || host.lagging) return false
  if (host.host_fault_severity === 'critical' || cardHasFault(card)) return false
  return card.state === 'free'
}

function isCardBusyNow(card: GpuCardView): boolean {
  return card.state === 'busy' || card.state === 'unattributed' || card.state === 'held_idle'
}

function buildHostFreeExportCmd(host: GpuHostView, freeCards: readonly GpuCardView[]): string | null {
  if (freeCards.length === 0) return null
  if (freeCards.length === 1) {
    return cardExportCmd(host, freeCards[0]!)
  }
  const validCards = freeCards.filter((c) => cardExportCmd(host, c) !== null)
  if (validCards.length === 0) return null
  if (validCards.length === 1) {
    return cardExportCmd(host, validCards[0]!)
  }
  const rt = cardRuntimeKind(host, validCards[0]!)
  const quote = (v: string) => `'${v.replace(/'/g, "'\\''")}'`
  if (rt === 'ascend') {
    const ids = validCards.map((c) => String(c.vendor_index ?? c.idx)).join(',')
    return `export ASCEND_RT_VISIBLE_DEVICES=${quote(ids)}`
  }
  if (rt === 'amd') {
    const ids = validCards.map((c) => String(c.vendor_index ?? c.idx)).join(',')
    return `export ROCR_VISIBLE_DEVICES=${quote(ids)}`
  }
  if (rt === 'nvidia') {
    const uuids = validCards.map((c) => c.uuid).join(',')
    return `export CUDA_DEVICE_ORDER=PCI_BUS_ID CUDA_VISIBLE_DEVICES=${quote(uuids)}`
  }
  return cardExportCmd(host, validCards[0]!)
}

function hostPresence(host: GpuHostView, tr: (zh: string, en: string) => string): {
  status: PresenceStatus
  label: string
} {
  if (!host.is_online || host.freshness === 'offline') {
    return { status: 'offline', label: tr('离线', 'Offline') }
  }
  if (host.freshness === 'stale' || host.lagging) {
    return { status: 'stale', label: tr('延迟', 'Stale') }
  }
  return { status: 'online', label: tr('在线', 'Online') }
}

function memBarTone(card: GpuCardView, pct: number): BarTone {
  if (cardHasFault(card)) return 'crimson'
  if (card.state === 'held_idle') return 'indigo'
  if (pct >= 85) return 'amber'
  if (pct < 15 && card.state === 'free') return 'emerald'
  return 'blue'
}

function utilBarTone(card: GpuCardView, pct: number): BarTone {
  if (cardHasFault(card)) return 'crimson'
  if (cardHasWarning(card) && pct >= 85) return 'amber'
  if (pct >= 92) return 'amber'
  return 'emerald'
}

function cardStateDotClass(host: GpuHostView, card: GpuCardView): string {
  if (!host.is_online || host.freshness === 'offline') {
    return 'bg-transparent border-[1.5px] border-[var(--mh-ink-muted)]'
  }
  if (cardHasFault(card)) return 'bg-[var(--mh-error)]'
  if (cardHasWarning(card) || card.state === 'held_idle') return 'bg-[var(--mh-warning)]'
  if (card.state === 'free') return 'bg-[var(--mh-success)]'
  if (card.state === 'busy' || card.state === 'unattributed') return 'bg-[var(--mh-primary)]'
  return 'bg-[var(--mh-ink-muted)]'
}

function tempColorClass(tempC: number | null | undefined): string {
  if (tempC === null || tempC === undefined || !Number.isFinite(tempC)) {
    return 'text-[var(--mh-ink-muted)]'
  }
  if (tempC >= 85) return 'text-[var(--mh-error-ink)] font-semibold'
  if (tempC >= 76) return 'text-[var(--mh-warning-ink)] font-semibold'
  return 'text-[var(--mh-ink-secondary)]'
}

function matchesSearch(host: GpuHostView, card: GpuCardView, q: string): boolean {
  if (!q) return true
  const hostHit =
    host.name.toLowerCase().includes(q) ||
    (host.display_name ?? '').toLowerCase().includes(q) ||
    (host.driver_version ?? '').toLowerCase().includes(q)
  if (hostHit) return true
  if ((card.name ?? '').toLowerCase().includes(q)) return true
  if (`#${card.idx}`.includes(q) || card.uuid.toLowerCase().includes(q)) return true
  if (card.procs?.some((p) => procMatchesSearch(p, q))) return true
  return false
}

function procMatchesSearch(proc: GpuProc, q: string): boolean {
  if ((proc.user ?? '').toLowerCase().includes(q)) return true
  if ((proc.name ?? '').toLowerCase().includes(q)) return true
  if ((proc.container ?? '').toLowerCase().includes(q)) return true
  if (String(proc.pid).includes(q)) return true
  return false
}

// ── Signature Thick 20px Nvitop Bar Component ──────────────────────────────

interface NvitopBarProps {
  kind: 'mem' | 'util'
  label: string
  pct: number | null
  readout: string
  tone: BarTone
  ariaLabel: string
  title?: string
}

/**
 * Thick 20px nvitop-inspired progress meter using a dual-layer `clip-path`
 * technique: text over the unfilled track renders in `--mh-ink` (contrast >13:1),
 * while text over the filled segment renders in pure `#ffffff` on a >=5.0:1
 * WCAG AA semantic fill — zero muddy mid-bar transitions in Light or Dark mode.
 */
function NvitopBar({
  kind,
  label,
  pct,
  readout,
  tone,
  ariaLabel,
  title,
}: NvitopBarProps) {
  const numericPct = pct === null ? 0 : clampPct(pct)
  const rightInset = Math.max(0, Math.min(100, 100 - numericPct))

  return (
    <div
      role="meter"
      aria-label={ariaLabel}
      aria-valuemin={0}
      aria-valuemax={100}
      aria-valuenow={pct === null ? undefined : Math.round(numericPct)}
      aria-valuetext={readout}
      title={title ?? `${label}: ${readout}`}
      data-testid="gpu-nvitop-bar"
      data-bar-kind={kind}
      className={cn(
        'relative h-[20px] w-full min-w-0 overflow-hidden rounded-[5px] border select-none',
        'border-[rgba(29,29,31,0.12)] bg-[#e5e5ea]',
        '[[data-mh-theme=dark]_&]:border-[rgba(255,255,255,0.12)] [[data-mh-theme=dark]_&]:bg-[#2c2c32]',
      )}
    >
      {/* Layer 1: Base track readout (high-contrast ink on neutral track) */}
      <div className="flex h-full w-full items-center justify-between gap-1.5 px-2 text-[11px] leading-none mh-mono text-[var(--mh-ink)]">
        <span className="shrink-0 font-semibold tracking-[0.02em]">{label}</span>
        <span className="truncate font-semibold">{readout}</span>
      </div>

      {/* Layer 2: Clipped semantic fill with inverted pure white readout */}
      <div
        aria-hidden="true"
        style={{ clipPath: `inset(0 ${rightInset}% 0 0)` }}
        className={cn(
          'pointer-events-none absolute inset-0 flex h-full w-full items-center justify-between gap-1.5 px-2',
          'text-[11px] leading-none mh-mono text-white transition-[clip-path] duration-300 ease-out',
          BAR_FILL_BG[tone],
        )}
      >
        <span className="shrink-0 font-semibold tracking-[0.02em]">{label}</span>
        <span className="truncate font-semibold">{readout}</span>
      </div>
    </div>
  )
}

// ── Clickable KPI Filter Tile ──────────────────────────────────────────────

interface KpiCardButtonProps {
  active: boolean
  label: string
  value: string | number
  sublabel: string
  toneClass: string
  testId: string
  onClick: () => void
}

function KpiCardButton({
  active,
  label,
  value,
  sublabel,
  toneClass,
  testId,
  onClick,
}: KpiCardButtonProps) {
  return (
    <button
      type="button"
      aria-pressed={active}
      data-testid={testId}
      onClick={onClick}
      className={cn(
        'group flex w-full flex-col items-start rounded-[14px] border p-3 text-left',
        'bg-[var(--mh-surface)] shadow-[var(--mh-card-shadow)]',
        'transition-[border-color,box-shadow,background-color] duration-150 ease-out',
        active
          ? 'border-[var(--mh-primary)] shadow-[0_0_0_2px_var(--mh-tonal-primary),var(--mh-card-shadow)]'
          : 'border-[var(--mh-hairline)] hover:border-[var(--mh-border-hover)] hover:shadow-[var(--mh-card-shadow-hover)]',
      )}
    >
      <span className="w-full truncate text-[11.5px] font-medium leading-snug text-[var(--mh-ink-muted)]">
        {label}
      </span>
      <span
        className={cn(
          'mt-1.5 text-[22px] font-semibold leading-none tracking-[-0.025em] mh-tabular',
          toneClass,
        )}
      >
        {value}
      </span>
      <span className="mt-1.5 w-full truncate text-[11px] leading-snug text-[var(--mh-ink-muted)]">
        {sublabel}
      </span>
    </button>
  )
}

// ── GPU Slot Row + Aligned Tree-Branch Processes ───────────────────────────

interface GpuSlotRowProps {
  host: GpuHostView
  card: GpuCardView
  nowMs: number
  copiedKey: string | null
  onCopyCmd: (key: string, cmd: string) => void
}

function GpuSlotRow({ host, card, nowMs, copiedKey, onCopyCmd }: GpuSlotRowProps) {
  const { tr, isZh } = useI18n()
  const runtime = cardRuntimeKind(host, card)
  const fault = cardHasFault(card)
  const warn = cardHasWarning(card)
  const freeNow = isCardFreeNow(host, card)
  const singleExport = freeNow ? cardExportCmd(host, card) : null
  const copyKey = `${host.agent_id}:${card.uuid}`
  const isCopied = copiedKey === copyKey

  const memPct =
    card.mem_used_mb != null && card.mem_total_mb != null && card.mem_total_mb > 0
      ? clampPct((card.mem_used_mb / card.mem_total_mb) * 100)
      : null
  const utilPct = card.util_pct != null && Number.isFinite(card.util_pct) ? clampPct(card.util_pct) : null

  const memLabel = card.unified
    ? 'UMA'
    : runtime === 'ascend' || (card.name ?? '').toUpperCase().includes('HBM')
      ? 'HBM'
      : 'MEM'
  const utilLabel = runtime === 'ascend' ? 'AIC' : 'UTL'

  const memReadout =
    memPct === null
      ? '—'
      : `${formatMbPair(card.mem_used_mb, card.mem_total_mb)} · ${Math.round(memPct)}%`
  const utilReadout = utilPct === null ? '—' : `${Math.round(utilPct)}%`

  const procs = card.procs ?? []
  const idleDuration =
    card.state === 'held_idle' ? formatDurationFromTimestamp(card.idle_since, nowMs, isZh) : null

  const faultSummary =
    card.fault_reasons?.[0]?.summary ??
    (card.lost
      ? tr('显卡掉卡 (Lost)', 'GPU lost')
      : card.ecc_uncorrected && card.ecc_uncorrected > 0
        ? `ECC ×${card.ecc_uncorrected}`
        : card.throttle && card.throttle.length > 0
          ? card.throttle.join(', ')
          : null)

  const stateTitle = fault
    ? tr('故障', 'Fault')
    : warn
      ? tr('告警', 'Warning')
      : card.state === 'free'
        ? tr('空闲可用', 'Free')
        : card.state === 'held_idle'
          ? tr('占卡空转', 'Held Idle')
          : card.state === 'busy'
            ? tr('计算中', 'Busy')
            : tr('未知', 'Unknown')

  return (
    <div
      data-testid="gpu-card-row"
      data-gpu-state={card.state}
      className={cn(
        'px-3.5 py-2.5 transition-colors',
        fault
          ? 'bg-[var(--mh-tonal-error)]/40'
          : warn || card.state === 'held_idle'
            ? 'bg-[var(--mh-tonal-warning)]/25'
            : 'hover:bg-[var(--mh-surface-subtle)]/45',
      )}
    >
      {/* Primary GPU Slot Line */}
      <div className="grid grid-cols-1 items-center gap-2 md:grid-cols-[44px_minmax(176px,220px)_minmax(0,1.45fr)_minmax(0,1fr)] xl:grid-cols-[44px_minmax(200px,260px)_minmax(0,1.45fr)_minmax(0,1fr)] md:gap-2.5">
        {/* Col 1: GPU Index Pill + State Indicator */}
        <div className="flex items-center gap-1.5">
          <span
            title={stateTitle}
            className={cn(
              'inline-flex h-[22px] w-[42px] shrink-0 items-center justify-center gap-1 rounded-[6px] border',
              'border-[var(--mh-hairline)] bg-[var(--mh-surface-subtle)] text-[11.5px] font-semibold mh-mono text-[var(--mh-ink)]',
            )}
          >
            <span
              aria-hidden="true"
              className={cn('h-[6px] w-[6px] shrink-0 rounded-full', cardStateDotClass(host, card))}
            />
            #{card.idx}
          </span>
        </div>

        {/* Col 2: Model Name + Hardware Sensors */}
        <div className="min-w-0">
          <div className="flex items-center gap-1.5 min-w-0">
            <span
              title={card.name ?? `GPU #${card.idx}`}
              className="truncate text-[12.5px] font-semibold leading-tight text-[var(--mh-ink)]"
            >
              {compactGpuModelName(card.name)}
            </span>
            {fault && (
              <Badge tone="error" size="xs" title={faultSummary ?? undefined}>
                <AlertTriangle className="h-2.5 w-2.5" aria-hidden="true" />
                {tr('故障', 'Fault')}
              </Badge>
            )}
            {!fault && warn && (
              <Badge tone="warning" size="xs" title={faultSummary ?? undefined}>
                {card.throttle?.length ? tr('降频', 'Throttle') : tr('告警', 'Warn')}
              </Badge>
            )}
            {!fault && !warn && card.state === 'held_idle' && (
              <Badge tone="warning" size="xs">
                {idleDuration
                  ? tr(`空转 ${idleDuration}`, `Idle ${idleDuration}`)
                  : tr('空转', 'Idle')}
              </Badge>
            )}
            {singleExport && (
              <button
                type="button"
                onClick={() => onCopyCmd(copyKey, singleExport)}
                title={tr(`复制 #${card.idx} 环境变量`, `Copy export cmd for #${card.idx}`)}
                aria-label={tr(`复制 #${card.idx} 环境变量`, `Copy export cmd for #${card.idx}`)}
                className="ml-auto flex h-5 w-5 shrink-0 items-center justify-center rounded-[5px] text-[var(--mh-ink-muted)] transition-colors hover:bg-[var(--mh-tonal-primary)] hover:text-[var(--mh-primary-ink)]"
              >
                {isCopied ? (
                  <Check className="h-3 w-3 text-[var(--mh-success)]" aria-hidden="true" />
                ) : (
                  <Copy className="h-3 w-3" aria-hidden="true" />
                )}
              </button>
            )}
          </div>

          <div className="mt-1 flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[11px] leading-none mh-mono text-[var(--mh-ink-muted)]">
            <span
              className={cn('inline-flex items-center gap-0.5', tempColorClass(card.temp_c))}
              title={tr('核心温度', 'GPU Temperature')}
            >
              <Thermometer className="h-[10.5px] w-[10.5px] shrink-0" aria-hidden="true" />
              {card.temp_c != null ? `${Math.round(card.temp_c)}°C` : '—'}
            </span>
            <span
              className="inline-flex items-center gap-0.5 text-[var(--mh-ink-secondary)]"
              title={tr('实时功耗 / 功耗上限', 'Power Draw / Limit')}
            >
              <Zap className="h-[10.5px] w-[10.5px] shrink-0 opacity-75" aria-hidden="true" />
              {card.power_w != null
                ? card.power_limit_w != null
                  ? `${Math.round(card.power_w)}/${Math.round(card.power_limit_w)}W`
                  : `${Math.round(card.power_w)}W`
                : '—'}
            </span>
            {card.fan_pct != null && (
              <span
                className="inline-flex items-center gap-0.5"
                title={tr('风扇转速', 'Fan Speed')}
              >
                <Fan className="h-[10.5px] w-[10.5px] shrink-0 opacity-75" aria-hidden="true" />
                {Math.round(card.fan_pct)}%
              </span>
            )}
          </div>
        </div>

        {/* Col 3: Thick 20px MEM / HBM Nvitop Bar */}
        <NvitopBar
          kind="mem"
          label={memLabel}
          pct={memPct}
          readout={memReadout}
          tone={memBarTone(card, memPct ?? 0)}
          ariaLabel={`GPU #${card.idx} ${memLabel} ${memReadout}`}
          title={
            card.mem_used_mb != null && card.mem_total_mb != null
              ? `${memLabel}: ${Math.round(card.mem_used_mb)} MiB / ${Math.round(card.mem_total_mb)} MiB (${Math.round(memPct ?? 0)}%)`
              : undefined
          }
        />

        {/* Col 4: Thick 20px UTL / AIC Nvitop Bar */}
        <NvitopBar
          kind="util"
          label={utilLabel}
          pct={utilPct}
          readout={utilReadout}
          tone={utilBarTone(card, utilPct ?? 0)}
          ariaLabel={`GPU #${card.idx} ${utilLabel} ${utilReadout}`}
          title={
            card.sm_clock_mhz != null
              ? `${utilLabel}: ${utilReadout} · SM ${card.sm_clock_mhz} MHz`
              : `${utilLabel}: ${utilReadout}`
          }
        />
      </div>

      {/* Aligned Tree-Branch Process Sub-Rows */}
      {procs.length > 0 && (
        <div
          className="mt-1.5 space-y-1"
          role="list"
          aria-label={tr(`GPU #${card.idx} 运行中进程`, `Processes on GPU #${card.idx}`)}
        >
          {procs.map((proc, pIdx) => {
            const isLast = pIdx === procs.length - 1
            const runtimeText =
              formatDurationFromTimestamp(proc.started_at, nowMs, isZh) ??
              (card.state === 'held_idle' ? idleDuration : null)
            return (
              <div
                key={`${proc.pid}-${pIdx}`}
                role="listitem"
                data-testid="gpu-proc-row"
                className="grid grid-cols-[44px_minmax(0,1fr)] items-center gap-2 md:gap-2.5 text-[11.5px] leading-snug"
              >
                {/* Tree Branch Connector aligned directly under #idx */}
                <div
                  aria-hidden="true"
                  className="flex items-center justify-end pr-1.5 text-[12px] mh-mono text-[var(--mh-ink-muted)] select-none"
                >
                  {isLast ? '└─' : '├─'}
                </div>

                {/* Aligned Process Telemetry Strip */}
                <div className="flex min-w-0 items-center gap-2 rounded-[6px] bg-[var(--mh-surface-subtle)]/75 px-2.5 py-[3px] border border-[var(--mh-hairline-subtle)]">
                  <span className="min-w-[78px] shrink-0 whitespace-nowrap text-[11px] mh-mono text-[var(--mh-ink-muted)]">
                    PID {proc.pid}
                  </span>

                  <Badge
                    tone={card.state === 'held_idle' ? 'warning' : 'primary'}
                    size="xs"
                    mono
                    truncate
                    className="max-w-[200px] shrink-0"
                    title={proc.user || tr('未知', 'unknown')}
                  >
                    {proc.user || tr('未知', 'unknown')}
                  </Badge>

                  {proc.container && (
                    <Badge
                      tone="neutral"
                      size="xs"
                      mono
                      truncate
                      className="hidden sm:inline-flex max-w-[220px] shrink-0"
                      title={proc.container}
                    >
                      {proc.container}
                    </Badge>
                  )}

                  <span
                    title={proc.name ?? undefined}
                    className="min-w-0 flex-1 truncate mh-mono text-[11.5px] text-[var(--mh-ink)]"
                  >
                    {proc.name || tr('(未命名进程)', '(unnamed process)')}
                  </span>

                  <span
                    title={tr('进程占用显存', 'Process GPU Memory')}
                    className="shrink-0 mh-mono text-[11.5px] font-semibold text-[var(--mh-ink)]"
                  >
                    {formatMbCompact(proc.mem_mb)}
                  </span>

                  {proc.sm_pct != null && Number.isFinite(proc.sm_pct) && (
                    <span
                      title={tr('进程算力占用', 'Process SM Utilization')}
                      className="hidden sm:inline-block min-w-[38px] shrink-0 text-right mh-mono text-[11px] text-[var(--mh-ink-secondary)]"
                    >
                      {Math.round(proc.sm_pct)}%
                    </span>
                  )}

                  {runtimeText && (
                    <span
                      title={tr('持续运行时间', 'Runtime Duration')}
                      className="shrink-0 mh-mono text-[11px] text-[var(--mh-ink-muted)]"
                    >
                      {runtimeText}
                    </span>
                  )}
                </div>
              </div>
            )
          })}
        </div>
      )}

      {/* Unattributed / Restricted Process Notice */}
      {procs.length === 0 && (card.state === 'unattributed' || (card.state === 'busy' && card.procs_state !== 'ok')) && (
        <div className="mt-1.5 grid grid-cols-[44px_minmax(0,1fr)] items-center gap-2 md:gap-2.5 text-[11px] text-[var(--mh-ink-muted)]">
          <span aria-hidden="true" className="pr-1.5 text-right mh-mono">
            └─
          </span>
          <span className="truncate">
            {card.procs_state === 'off' || card.procs_state === 'unsupported'
              ? tr('该主机未开启进程级采样', 'Per-process telemetry disabled on this host')
              : tr('检测到活跃负载，进程归属受限或尚未上报', 'Active workload detected; process attribution unavailable')}
          </span>
        </div>
      )}
    </div>
  )
}

// ── Sequoia Rack Bay Host Card ─────────────────────────────────────────────

interface GpuHostBayCardProps {
  host: GpuHostView
  visibleCards: GpuCardView[]
  nowMs: number
  copiedKey: string | null
  liveSessionCount: number
  onCopyCmd: (key: string, cmd: string) => void
  onOpenTerminal: (agentId: string) => void
  onQuickExec: (agentId: string) => void
  onViewSessions: (agentId: string) => void
}

function GpuHostBayCard({
  host,
  visibleCards,
  nowMs,
  copiedKey,
  liveSessionCount,
  onCopyCmd,
  onOpenTerminal,
  onQuickExec,
  onViewSessions,
}: GpuHostBayCardProps) {
  const { tr } = useI18n()
  const presence = hostPresence(host, tr)
  const freeCards = useMemo(() => host.gpus.filter((g) => isCardFreeNow(host, g)), [host])
  const freeExportCmd = useMemo(() => buildHostFreeExportCmd(host, freeCards), [host, freeCards])
  const hostCopyKey = `host:${host.agent_id}`
  const isHostCopied = copiedKey === hostCopyKey
  const faulty = hostHasFault(host)

  const res = host.host
  const cpuText = res?.cpu_pct != null ? `${Math.round(res.cpu_pct)}%` : null
  const ramText =
    res?.mem_used_mb != null && res?.mem_total_mb != null && res.mem_total_mb > 0
      ? `${formatBytes(res.mem_used_mb * 1_048_576)} / ${formatBytes(res.mem_total_mb * 1_048_576)}`
      : null
  const loadText = res?.load1 != null && Number.isFinite(res.load1) ? res.load1.toFixed(1) : null

  return (
    <Card
      padding="none"
      data-testid="gpu-host-card"
      data-host-name={host.name}
      className={cn(
        'overflow-hidden',
        faulty && 'border-[var(--mh-warning)]/60',
      )}
    >
      {/* Rack Bay Header */}
      <div className="flex flex-wrap items-center justify-between gap-2.5 border-b border-[var(--mh-hairline)] bg-[var(--mh-surface-subtle)]/70 px-3.5 py-2.5">
        <div className="flex min-w-0 flex-wrap items-center gap-2">
          <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-[8px] border border-[var(--mh-hairline)] bg-[var(--mh-surface)] text-[var(--mh-ink-secondary)] shadow-[var(--mh-btn-shadow)]">
            <OsIcon os={host.os} size={15} />
          </span>

          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-1.5">
              <h3
                title={host.display_name || host.name}
                className="truncate text-[13.5px] font-semibold leading-tight text-[var(--mh-ink)]"
              >
                {host.display_name || host.name}
              </h3>
              <PresencePill status={presence.status} label={presence.label} />
              {host.source !== 'org' && (
                <Badge tone="neutral" size="xs">
                  {host.source === 'invited' ? tr('受邀', 'Invited') : tr('共享', 'Shared')}
                </Badge>
              )}
              {host.driver_version && (
                <Badge tone="neutral" size="xs" mono>
                  {host.backend ? `${host.backend.toUpperCase()} ` : ''}
                  {host.driver_version}
                </Badge>
              )}
              {faulty && (
                <Badge tone={host.host_fault_severity === 'critical' ? 'error' : 'warning'} size="xs">
                  <AlertTriangle className="h-2.5 w-2.5" aria-hidden="true" />
                  {tr('需关注', 'Attention')}
                </Badge>
              )}
            </div>
          </div>
        </div>

        {/* Host Resource Pills & Copy Free GPUs Action */}
        <div className="flex flex-wrap items-center gap-1.5">
          {cpuText && (
            <Badge tone="neutral" size="xs" mono title={tr('主机 CPU 使用率', 'Host CPU Usage')}>
              CPU {cpuText}
            </Badge>
          )}
          {ramText && (
            <Badge tone="neutral" size="xs" mono title={tr('主机内存占用', 'Host RAM Usage')}>
              RAM {ramText}
            </Badge>
          )}
          {loadText && (
            <Badge tone="neutral" size="xs" mono title={tr('1 分钟平均负载', '1m Load Average')}>
              LD {loadText}
            </Badge>
          )}

          <Badge tone={freeCards.length > 0 ? 'success' : 'neutral'} size="xs" mono>
            {tr(`${freeCards.length}/${host.total_count} 空闲`, `${freeCards.length}/${host.total_count} Free`)}
          </Badge>

          {liveSessionCount > 0 && (
            <button
              type="button"
              data-testid={`gpu-host-sessions-${host.agent_id}`}
              onClick={() => onViewSessions(host.agent_id)}
              title={tr('查看该 GPU 主机活跃终端会话', 'View active terminal sessions')}
            >
              <Badge tone="primary" size="xs" mono>
                <TerminalSquare className="h-2.5 w-2.5" aria-hidden="true" />
                {tr(`${liveSessionCount} 会话`, `${liveSessionCount} live`)}
              </Badge>
            </button>
          )}

          {visibleCards.length !== host.gpus.length && (
            <Badge tone="primary" size="xs" mono>
              {tr(`筛出 ${visibleCards.length}/${host.gpus.length}`, `Showing ${visibleCards.length}/${host.gpus.length}`)}
            </Badge>
          )}

          {host.is_online && (
            <>
              <Button
                variant="tonal"
                size="xs"
                data-testid={`gpu-open-terminal-${host.agent_id}`}
                icon={<TerminalSquare className="h-3 w-3" aria-hidden="true" />}
                onClick={() => onOpenTerminal(host.agent_id)}
              >
                {tr('终端', 'Terminal')}
              </Button>
              <Button
                variant="secondary"
                size="xs"
                data-testid={`gpu-quick-exec-${host.agent_id}`}
                icon={<Terminal className="h-3 w-3" aria-hidden="true" />}
                onClick={() => onQuickExec(host.agent_id)}
              >
                {tr('快速执行', 'Quick Exec')}
              </Button>
            </>
          )}

          <Button
            variant={freeExportCmd ? 'tonal' : 'secondary'}
            size="xs"
            disabled={!freeExportCmd}
            data-testid="gpu-copy-free-btn"
            icon={
              isHostCopied ? (
                <Check className="h-3 w-3 text-[var(--mh-success)]" aria-hidden="true" />
              ) : (
                <Copy className="h-3 w-3" aria-hidden="true" />
              )
            }
            onClick={() => {
              if (freeExportCmd) onCopyCmd(hostCopyKey, freeExportCmd)
            }}
            title={
              freeExportCmd ??
              tr('当前无空闲显卡可复制', 'No free GPUs available to copy')
            }
          >
            {isHostCopied
              ? tr('已复制', 'Copied')
              : tr('复制空闲卡', 'Copy Free GPUs')}
          </Button>
        </div>
      </div>

      {/* Host-Level Fault / Status Banner */}
      {host.status !== 'ok' && host.status_detail && (
        <div className="border-b border-[var(--mh-hairline)] bg-[var(--mh-tonal-warning)] px-3.5 py-2 text-[12px] text-[var(--mh-warning-ink)]">
          {host.status_detail}
        </div>
      )}

      {/* GPU Slot Rows */}
      {visibleCards.length === 0 ? (
        <div className="px-4 py-6 text-center text-[12.5px] text-[var(--mh-ink-muted)]">
          {tr('该主机暂无上报 GPU 设备。', 'No GPUs reported on this host.')}
        </div>
      ) : (
        <div className="divide-y divide-[var(--mh-hairline-subtle)]">
          {visibleCards.map((card) => (
            <GpuSlotRow
              key={card.uuid || `${host.agent_id}-${card.idx}`}
              host={host}
              card={card}
              nowMs={nowMs}
              copiedKey={copiedKey}
              onCopyCmd={onCopyCmd}
            />
          ))}
        </div>
      )}
    </Card>
  )
}

// ── Users Tab Ranked Table ─────────────────────────────────────────────────

interface UserLiveOverlay {
  avgSmPct: number | null
  avgMemPct: number | null
}

function buildLiveUserTelemetryMap(hosts: readonly GpuHostView[]): Map<string, UserLiveOverlay> {
  const accum = new Map<
    string,
    { smSum: number; smCount: number; memPctSum: number; memPctCount: number }
  >()
  for (const h of hosts) {
    if (!h.is_online) continue
    for (const card of h.gpus) {
      const totalMb = card.mem_total_mb ?? 0
      for (const proc of card.procs ?? []) {
        const user = proc.user?.trim()
        if (!user) continue
        let entry = accum.get(user)
        if (!entry) {
          entry = { smSum: 0, smCount: 0, memPctSum: 0, memPctCount: 0 }
          accum.set(user, entry)
        }
        if (proc.sm_pct != null && Number.isFinite(proc.sm_pct)) {
          entry.smSum += proc.sm_pct
          entry.smCount += 1
        }
        if (proc.mem_mb != null && Number.isFinite(proc.mem_mb) && totalMb > 0) {
          entry.memPctSum += Math.min(100, (proc.mem_mb / totalMb) * 100)
          entry.memPctCount += 1
        }
      }
    }
  }
  const out = new Map<string, UserLiveOverlay>()
  for (const [u, a] of accum.entries()) {
    out.set(u, {
      avgSmPct: a.smCount > 0 ? Math.round(a.smSum / a.smCount) : null,
      avgMemPct: a.memPctCount > 0 ? Math.round(a.memPctSum / a.memPctCount) : null,
    })
  }
  return out
}

interface UsersUsagePanelProps {
  range: GpuRange
  onRangeChange: (next: GpuRange) => void
  users: readonly GpuUserRow[]
  fleetHosts: readonly GpuHostView[]
  isLoading: boolean
  error: Error | null
  onRetry: () => void
}

function UsersUsagePanel({
  range,
  onRangeChange,
  users,
  fleetHosts,
  isLoading,
  error,
  onRetry,
}: UsersUsagePanelProps) {
  const { tr } = useI18n()

  const rangeOptions: ReadonlyArray<SegmentedOption<GpuRange>> = useMemo(
    () => [
      { value: '1h', label: '1h', testId: 'gpu-range-1h' },
      { value: '24h', label: '24h', testId: 'gpu-range-24h' },
      { value: '7d', label: '7d', testId: 'gpu-range-7d' },
      { value: '30d', label: '30d', testId: 'gpu-range-30d' },
    ],
    [],
  )

  const liveOverlay = useMemo(() => buildLiveUserTelemetryMap(fleetHosts), [fleetHosts])

  const ranked = useMemo(() => {
    return [...users].sort((a, b) => {
      const totalDiff = b.busy_gpu_hours + b.held_gpu_hours - (a.busy_gpu_hours + a.held_gpu_hours)
      if (Math.abs(totalDiff) > 0.01) return totalDiff
      return b.live_gpus - a.live_gpus
    })
  }, [users])

  const maxHours = useMemo(
    () => Math.max(0.1, ...ranked.map((u) => u.busy_gpu_hours + u.held_gpu_hours)),
    [ranked],
  )

  const totalFleetVramMb = useMemo(() => {
    let sum = 0
    for (const h of fleetHosts) {
      for (const g of h.gpus) {
        if (g.mem_total_mb && Number.isFinite(g.mem_total_mb)) sum += g.mem_total_mb
      }
    }
    return sum
  }, [fleetHosts])

  const totalGpuHours = useMemo(
    () => ranked.reduce((acc, u) => acc + u.busy_gpu_hours + u.held_gpu_hours, 0),
    [ranked],
  )

  return (
    <div className="space-y-3" data-testid="gpu-users-panel">
      <div className="flex flex-wrap items-center justify-between gap-2.5">
        <SegmentedControl
          value={range}
          onChange={onRangeChange}
          options={rangeOptions}
          size="sm"
          ariaLabel={tr('统计时间范围', 'Usage time range')}
          testId="gpu-users-range"
        />
        <div className="flex items-center gap-2 text-[12px] text-[var(--mh-ink-muted)]">
          <span>
            {tr(
              `共 ${ranked.length} 位用户 · 累计 ${totalGpuHours.toFixed(1)} 卡时`,
              `${ranked.length} users · ${totalGpuHours.toFixed(1)} GPU-h total`,
            )}
          </span>
        </div>
      </div>

      {error && (
        <AlertBanner
          tone="error"
          title={tr('加载用户占用统计失败', 'Failed to load user GPU usage')}
          action={
            <Button size="xs" variant="secondary" onClick={onRetry}>
              {tr('重试', 'Retry')}
            </Button>
          }
        >
          {error.message}
        </AlertBanner>
      )}

      {isLoading && ranked.length === 0 ? (
        <Card>
          <LoadingShell label={tr('正在汇总用户算力统计…', 'Aggregating user GPU usage…')} />
        </Card>
      ) : ranked.length === 0 ? (
        <Card>
          <EmptyState
            icon={<Users className="h-5 w-5" aria-hidden="true" />}
            title={tr('该时间段暂无用户占卡记录', 'No GPU usage recorded in this range')}
            description={tr(
              '切换到更长的时间窗口（如 7d 或 30d）查看历史统计。',
              'Switch to a wider window (e.g. 7d or 30d) to inspect historical usage.',
            )}
          />
        </Card>
      ) : (
        <Card padding="none" className="overflow-hidden">
          {/* Column Header */}
          <div className="hidden md:grid md:grid-cols-[minmax(140px,1.15fr)_minmax(180px,1.65fr)_76px_88px_112px_minmax(128px,1fr)] items-center gap-2.5 border-b border-[var(--mh-hairline)] bg-[var(--mh-surface-subtle)]/75 px-4 py-2 text-[11px] font-semibold text-[var(--mh-ink-muted)]">
            <span>{tr('用户', 'User')}</span>
            <span>{tr('GPU 卡时 (计算 / 空转)', 'GPU-Hours (Busy / Idle)')}</span>
            <span className="text-right">{tr('实时卡数', 'Live GPUs')}</span>
            <span className="text-right">{tr('平均利用率', 'Avg Util')}</span>
            <span className="text-right">{tr('平均显存 / 实时', 'Avg Mem / Live')}</span>
            <span>{tr('活跃主机', 'Active Hosts')}</span>
          </div>

          <div className="divide-y divide-[var(--mh-hairline-subtle)]">
            {ranked.map((row, idx) => {
              const totalHrs = row.busy_gpu_hours + row.held_gpu_hours
              const busyRatio = totalHrs > 0 ? Math.round((row.busy_gpu_hours / totalHrs) * 100) : 0
              const busyBarW = Math.min(100, (row.busy_gpu_hours / maxHours) * 100)
              const heldBarW = Math.min(100 - busyBarW, (row.held_gpu_hours / maxHours) * 100)
              const overlay = liveOverlay.get(row.user)
              const avgUtilDisplay = overlay?.avgSmPct ?? busyRatio
              const memSharePct =
                overlay?.avgMemPct ??
                (totalFleetVramMb > 0 && row.live_mem_mb > 0
                  ? Math.min(100, Math.round((row.live_mem_mb / totalFleetVramMb) * 100))
                  : null)

              const utilTone: BadgeTone =
                avgUtilDisplay >= 70 ? 'success' : avgUtilDisplay >= 35 ? 'primary' : 'warning'

              return (
                <div
                  key={row.user}
                  data-testid="gpu-user-row"
                  className="grid grid-cols-1 items-center gap-2 px-4 py-3 transition-colors hover:bg-[var(--mh-surface-subtle)]/45 md:grid-cols-[minmax(140px,1.15fr)_minmax(180px,1.65fr)_76px_88px_112px_minmax(128px,1fr)] md:gap-2.5"
                >
                  {/* Username + Rank */}
                  <div className="flex min-w-0 items-center gap-2">
                    <span className="w-5 shrink-0 text-[11px] font-semibold mh-mono text-[var(--mh-ink-muted)]">
                      #{idx + 1}
                    </span>
                    <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-[var(--mh-tonal-primary)] text-[11px] font-semibold uppercase text-[var(--mh-primary-ink)]">
                      {row.user.slice(0, 1)}
                    </span>
                    <span
                      title={row.user}
                      className="truncate text-[13px] font-semibold text-[var(--mh-ink)]"
                    >
                      {row.user}
                    </span>
                  </div>

                  {/* GPU-Hours + Stacked Proportion Bar */}
                  <div className="min-w-0">
                    <div className="flex items-baseline justify-between gap-2 text-[12px] mh-tabular">
                      <span className="font-semibold text-[var(--mh-ink)]">
                        {totalHrs.toFixed(1)} <span className="text-[11px] font-normal text-[var(--mh-ink-muted)]">GPU-h</span>
                      </span>
                      <span className="truncate text-[11px] mh-mono text-[var(--mh-ink-muted)]">
                        {row.busy_gpu_hours.toFixed(1)}h / {row.held_gpu_hours.toFixed(1)}h
                      </span>
                    </div>
                    <div
                      aria-hidden="true"
                      className="mt-1.5 flex h-[8px] w-full overflow-hidden rounded-full bg-[var(--mh-surface-subtle)]"
                    >
                      <div
                        style={{ width: `${busyBarW}%` }}
                        className="h-full bg-[var(--mh-primary)] transition-[width] duration-300"
                      />
                      <div
                        style={{ width: `${heldBarW}%` }}
                        className="h-full bg-[var(--mh-warning)] transition-[width] duration-300"
                      />
                    </div>
                  </div>

                  {/* Live GPUs */}
                  <div className="flex items-center justify-between md:justify-end">
                    <span className="text-[11.5px] text-[var(--mh-ink-muted)] md:hidden">
                      {tr('实时卡数', 'Live GPUs')}
                    </span>
                    <span className="mh-mono text-[13px] font-semibold text-[var(--mh-ink)]">
                      {row.live_gpus}
                    </span>
                  </div>

                  {/* Avg Util % */}
                  <div className="flex items-center justify-between md:justify-end">
                    <span className="text-[11.5px] text-[var(--mh-ink-muted)] md:hidden">
                      {tr('平均利用率', 'Avg Util')}
                    </span>
                    <Badge tone={utilTone} size="xs" mono>
                      {avgUtilDisplay}%
                    </Badge>
                  </div>

                  {/* Avg Mem % / Live VRAM */}
                  <div className="flex items-center justify-between md:flex-col md:items-end md:justify-center">
                    <span className="text-[11.5px] text-[var(--mh-ink-muted)] md:hidden">
                      {tr('显存占用', 'VRAM')}
                    </span>
                    <div className="text-right">
                      <div className="mh-mono text-[12px] font-medium text-[var(--mh-ink)]">
                        {memSharePct != null ? `${memSharePct}%` : '—'}
                      </div>
                      <div className="mh-mono text-[10.5px] text-[var(--mh-ink-muted)]">
                        {formatMbCompact(row.live_mem_mb)}
                      </div>
                    </div>
                  </div>

                  {/* Active Hosts */}
                  <div className="flex flex-wrap items-center gap-1 min-w-0">
                    {row.hosts.length > 0 ? (
                      row.hosts.map((hostName) => (
                        <Badge
                          key={hostName}
                          tone="neutral"
                          size="xs"
                          mono
                          truncate
                          title={hostName}
                          className="max-w-full"
                        >
                          {hostName}
                        </Badge>
                      ))
                    ) : (
                      <span className="text-[11.5px] text-[var(--mh-ink-muted)]">—</span>
                    )}
                  </div>
                </div>
              )
            })}
          </div>
        </Card>
      )}
    </div>
  )
}

// ── Main GPU Cluster Monitor Page ──────────────────────────────────────────

export default function GpuPage() {
  const { tr, locale } = useI18n()
  const toast = useToast()
  const router = useOptionalDesktopRouter()
  const navigateTerminal = (params: Record<string, string>) => {
    if (router) {
      router.navigate('terminal', params)
    } else if (typeof window !== 'undefined') {
      window.location.hash = formatHashUrl('terminal', params)
    }
  }
  const epoch = useAccountEpoch()
  const visible = useDocumentVisible()

  const gpuSessionsQuery = useQuery({
    queryKey: queryKeys.terminal.sessions(epoch),
    queryFn: () => desktopApi.terminal.listSessions(),
    staleTime: 10_000,
    refetchInterval: visible ? 15_000 : false,
  })

  const liveSessionsByHost = useMemo(() => {
    const counts = new Map<string, number>()
    for (const s of gpuSessionsQuery.data ?? []) {
      if (s.process_state === 'running') {
        counts.set(s.agent_id, (counts.get(s.agent_id) ?? 0) + 1)
      }
    }
    return counts
  }, [gpuSessionsQuery.data])

  const [activeTab, setActiveTab] = useState<GpuTab>('cluster')
  const [isTabPending, startTransition] = useTransition()
  const [livePaused, setLivePaused] = useState(false)
  const [kpiFilter, setKpiFilter] = useState<KpiFilter>('all')
  const [searchRaw, setSearchRaw] = useState('')
  const deferredSearch = useDeferredValue(searchRaw.trim().toLowerCase())
  const [usersRange, setUsersRange] = useState<GpuRange>('24h')
  const [copiedKey, setCopiedKey] = useState<string | null>(null)
  const copyTimerRef = useRef<number | null>(null)

  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current)
      }
    }
  }, [])

  const liveActive = visible && !livePaused

  const fleetQuery = useQuery({
    queryKey: queryKeys.gpu.fleet(epoch),
    queryFn: () => desktopApi.gpu.getFleet({ live: !livePaused }),
    refetchInterval: liveActive ? 3_000 : false,
    staleTime: 2_000,
  })

  const usersQuery = useQuery({
    queryKey: queryKeys.gpu.users(epoch, usersRange),
    queryFn: () => desktopApi.gpu.getUsers(usersRange),
    enabled: activeTab === 'users',
    refetchInterval: liveActive && activeTab === 'users' ? 15_000 : false,
    staleTime: 10_000,
  })

  const hosts = fleetQuery.data?.hosts ?? []
  const summary = useMemo(
    () => fleetQuery.data?.summary ?? computeGpuFleetSummary(hosts),
    [fleetQuery.data?.summary, hosts],
  )
  const nowMs = fleetQuery.data?.server_time_ms ?? Date.now()
  const faultAndWarnCount = (summary.gpus_fault ?? 0) + (summary.gpus_warning ?? 0)

  const filteredHostBays = useMemo(() => {
    const out: Array<{ host: GpuHostView; cards: GpuCardView[] }> = []
    for (const host of hosts) {
      if (kpiFilter === 'online' && (!host.is_online || host.freshness === 'offline')) {
        continue
      }
      const matchingCards = host.gpus.filter((card) => {
        if (deferredSearch && !matchesSearch(host, card, deferredSearch)) {
          return false
        }
        if (kpiFilter === 'free') return isCardFreeNow(host, card)
        if (kpiFilter === 'busy') return isCardBusyNow(card)
        if (kpiFilter === 'fault') {
          return cardHasFault(card) || cardHasWarning(card) || hostHasFault(host)
        }
        return true
      })

      if (matchingCards.length > 0) {
        out.push({ host, cards: matchingCards })
      } else if (
        kpiFilter === 'all' &&
        !deferredSearch &&
        host.gpus.length === 0
      ) {
        out.push({ host, cards: [] })
      } else if (
        kpiFilter === 'fault' &&
        hostHasFault(host) &&
        (!deferredSearch || host.name.toLowerCase().includes(deferredSearch))
      ) {
        out.push({ host, cards: host.gpus })
      }
    }
    return out
  }, [hosts, kpiFilter, deferredSearch])

  const handleCopyCmd = async (key: string, cmd: string) => {
    const ok = await copyTextToClipboard(cmd)
    if (ok) {
      setCopiedKey(key)
      toast.success(tr('已复制环境变量命令', 'Copied GPU export command'))
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current)
      }
      copyTimerRef.current = window.setTimeout(() => {
        copyTimerRef.current = null
        setCopiedKey((prev) => (prev === key ? null : prev))
      }, 1800)
    } else {
      toast.error(tr('无法访问系统剪贴板', 'Unable to access system clipboard'))
    }
  }

  const handleOpenWeb = async () => {
    try {
      await desktopApi.daemon.openGpuWeb()
    } catch (err) {
      toast.error(
        err instanceof Error
          ? err.message
          : tr('无法打开 Web GPU 监控页', 'Failed to open GPU Web monitor'),
      )
    }
  }

  const handleManualRefresh = () => {
    void fleetQuery.refetch()
    if (activeTab === 'users') {
      void usersQuery.refetch()
    }
  }

  const toggleKpiFilter = (next: KpiFilter) => {
    setKpiFilter((prev) => (prev === next ? 'all' : next))
  }

  const tabItems: ReadonlyArray<TabBarItem<GpuTab>> = useMemo(
    () => [
      {
        value: 'cluster',
        label: tr('集群实时监控', 'Live Cluster'),
        icon: <Activity className="h-3.5 w-3.5" aria-hidden="true" />,
        badge: (
          <Badge tone="neutral" size="xs" mono>
            {summary.gpus_total}
          </Badge>
        ),
        testId: 'gpu-tab-cluster',
      },
      {
        value: 'users',
        label: tr('用户占用统计', 'Usage by User'),
        icon: <Users className="h-3.5 w-3.5" aria-hidden="true" />,
        testId: 'gpu-tab-users',
      },
    ],
    [tr, summary.gpus_total],
  )

  const isRefreshing =
    fleetQuery.isFetching || (activeTab === 'users' && usersQuery.isFetching)

  return (
    <div className="space-y-4" data-testid="gpu-page">
      <PageHeader
        icon={<Cpu className="h-[18px] w-[18px]" aria-hidden="true" />}
        title={tr('GPU 集群监控', 'GPU Cluster Monitor')}
        badge={
          <PresencePill
            testId="gpu-live-indicator"
            status={liveActive ? 'online' : 'stale'}
            label={
              liveActive
                ? tr('实时 3s', 'Live 3s')
                : livePaused
                  ? tr('已暂停', 'Paused')
                  : tr('后台挂起', 'Background')
            }
            title={
              liveActive
                ? tr('每 3 秒自动刷新，窗口隐藏时自动暂停', 'Auto-refreshing every 3s; pauses when hidden')
                : tr('实时轮询已暂停', 'Live polling paused')
            }
          />
        }
        subtitle={
          fleetQuery.data
            ? tr(
                `${summary.hosts_online}/${summary.hosts_total} 台主机在线 · 上次同步 ${formatRelativeTime(fleetQuery.data.server_time_ms, locale)}`,
                `${summary.hosts_online}/${summary.hosts_total} hosts online · Updated ${formatRelativeTime(fleetQuery.data.server_time_ms, locale)}`,
              )
            : tr('跨主机实时显卡算力、显存与进程树监控', 'Real-time multi-host GPU compute, VRAM, and process monitor')
        }
        actions={
          <>
            <Button
              variant={livePaused ? 'tonal' : 'secondary'}
              size="sm"
              data-testid="gpu-live-toggle"
              icon={
                livePaused ? (
                  <Play className="h-3.5 w-3.5" aria-hidden="true" />
                ) : (
                  <Pause className="h-3.5 w-3.5" aria-hidden="true" />
                )
              }
              onClick={() => setLivePaused((prev) => !prev)}
            >
              {livePaused ? tr('恢复实时', 'Resume Live') : tr('暂停实时', 'Pause Live')}
            </Button>

            <Button
              variant="secondary"
              size="sm"
              data-testid="gpu-open-web-btn"
              icon={<ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />}
              onClick={() => void handleOpenWeb()}
            >
              {tr('在 Web 打开', 'Open Web')}
            </Button>

            <Button
              variant="secondary"
              size="sm"
              loading={isRefreshing}
              data-testid="gpu-refresh-btn"
              icon={<RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />}
              onClick={handleManualRefresh}
            >
              {tr('刷新', 'Refresh')}
            </Button>
          </>
        }
      />

      <TabBar
        value={activeTab}
        onChange={(next) => {
          startTransition(() => {
            setActiveTab(next)
          })
        }}
        items={tabItems}
        pending={isTabPending}
        ariaLabel={tr('GPU 监控视图', 'GPU monitor views')}
        testId="gpu-tabs"
      />

      {activeTab === 'cluster' ? (
        <div className="space-y-4" data-testid="gpu-cluster-panel">
          {/* Clickable KPI Filter Ribbon */}
          <div
            className="grid grid-cols-2 gap-3 md:grid-cols-5"
            role="group"
            aria-label={tr('GPU 状态筛选指标', 'GPU status filter KPIs')}
          >
            <KpiCardButton
              testId="gpu-kpi-all"
              active={kpiFilter === 'all'}
              label={tr('总 GPU 数', 'Total GPUs')}
              value={summary.gpus_total}
              sublabel={tr(`${summary.hosts_total} 台算力节点`, `${summary.hosts_total} compute hosts`)}
              toneClass="text-[var(--mh-ink)]"
              onClick={() => setKpiFilter('all')}
            />
            <KpiCardButton
              testId="gpu-kpi-free"
              active={kpiFilter === 'free'}
              label={tr('空闲可用', 'Free GPUs')}
              value={summary.gpus_free}
              sublabel={tr('点击筛选空闲卡', 'Filter idle & ready')}
              toneClass="text-[var(--mh-success-ink)]"
              onClick={() => toggleKpiFilter('free')}
            />
            <KpiCardButton
              testId="gpu-kpi-busy"
              active={kpiFilter === 'busy'}
              label={tr('正在使用', 'Busy GPUs')}
              value={summary.gpus_busy + summary.gpus_held_idle}
              sublabel={
                summary.gpus_held_idle > 0
                  ? tr(`含 ${summary.gpus_held_idle} 张占卡空转`, `${summary.gpus_held_idle} held idle`)
                  : tr('活跃计算中', 'Active workloads')
              }
              toneClass="text-[var(--mh-primary-ink)]"
              onClick={() => toggleKpiFilter('busy')}
            />
            <KpiCardButton
              testId="gpu-kpi-fault"
              active={kpiFilter === 'fault'}
              label={tr('告警 / 故障', 'Warnings / Faults')}
              value={faultAndWarnCount}
              sublabel={
                summary.gpus_fault > 0
                  ? tr(`${summary.gpus_fault} 严重 · ${summary.gpus_warning ?? 0} 告警`, `${summary.gpus_fault} fault · ${summary.gpus_warning ?? 0} warn`)
                  : faultAndWarnCount > 0
                    ? tr('温度或降频告警', 'Thermal / throttle warn')
                    : tr('健康无异常', 'All cards healthy')
              }
              toneClass={
                summary.gpus_fault > 0
                  ? 'text-[var(--mh-error-ink)]'
                  : faultAndWarnCount > 0
                    ? 'text-[var(--mh-warning-ink)]'
                    : 'text-[var(--mh-ink-secondary)]'
              }
              onClick={() => toggleKpiFilter('fault')}
            />
            <KpiCardButton
              testId="gpu-kpi-online"
              active={kpiFilter === 'online'}
              label={tr('在线主机', 'Online Hosts')}
              value={`${summary.hosts_online}/${summary.hosts_total}`}
              sublabel={tr('实时心跳正常', 'Live telemetry active')}
              toneClass="text-[var(--mh-ink)]"
              onClick={() => toggleKpiFilter('online')}
            />
          </div>

          {/* Search & Active Filter Toolbar */}
          <div className="flex flex-wrap items-center gap-2.5">
            <SearchInput
              value={searchRaw}
              onChange={setSearchRaw}
              placeholder={tr(
                '搜索主机名、显卡型号、用户名或进程命令…',
                'Search hostname, GPU model, user, or process…',
              )}
              clearLabel={tr('清除搜索', 'Clear search')}
              size="sm"
              testId="gpu-search-input"
              className="min-w-[220px] flex-1 max-w-[420px]"
            />

            {(kpiFilter !== 'all' || deferredSearch.length > 0) && (
              <Button
                variant="ghost"
                size="sm"
                data-testid="gpu-reset-filters-btn"
                icon={<RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />}
                onClick={() => {
                  setKpiFilter('all')
                  setSearchRaw('')
                }}
              >
                {tr('重置筛选', 'Reset Filters')}
              </Button>
            )}
          </div>

          {fleetQuery.error && (
            <AlertBanner
              tone="error"
              title={tr('获取 GPU 集群遥测失败', 'Failed to fetch GPU cluster telemetry')}
              action={
                <Button size="xs" variant="secondary" onClick={() => void fleetQuery.refetch()}>
                  {tr('重试', 'Retry')}
                </Button>
              }
            >
              {fleetQuery.error instanceof Error
                ? fleetQuery.error.message
                : tr('请确认守护进程与控制面连接正常。', 'Check daemon and control-plane connectivity.')}
            </AlertBanner>
          )}

          {fleetQuery.isLoading && hosts.length === 0 ? (
            <Card>
              <LoadingShell label={tr('正在连接 GPU 集群遥测…', 'Connecting to GPU cluster telemetry…')} />
            </Card>
          ) : hosts.length === 0 ? (
            <Card>
              <EmptyState
                icon={<Server className="h-5 w-5" aria-hidden="true" />}
                title={tr('暂无已接入的 GPU 服务器', 'No GPU servers enrolled yet')}
                description={tr(
                  '在配备 NVIDIA / Ascend / AMD GPU 的主机上运行 MeshHarbor Agent 后，显卡遥测将自动汇入此集群视图。',
                  'Enroll hosts with NVIDIA, Ascend, or AMD GPUs running MeshHarbor Agent to see real-time fleet telemetry here.',
                )}
                action={
                  <Button
                    variant="secondary"
                    size="sm"
                    icon={<RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />}
                    onClick={() => void fleetQuery.refetch()}
                  >
                    {tr('重新检测', 'Check Again')}
                  </Button>
                }
              />
            </Card>
          ) : filteredHostBays.length === 0 ? (
            <Card>
              <EmptyState
                compact
                icon={<Cpu className="h-5 w-5" aria-hidden="true" />}
                title={tr('没有符合当前筛选条件的 GPU', 'No GPUs match the active filter')}
                description={tr(
                  '尝试清除搜索关键字或点击「总 GPU 数」恢复完整集群视图。',
                  'Clear the search query or click Total GPUs to restore the full fleet view.',
                )}
                action={
                  <Button
                    variant="secondary"
                    size="sm"
                    onClick={() => {
                      setKpiFilter('all')
                      setSearchRaw('')
                    }}
                  >
                    {tr('显示全部显卡', 'Show All GPUs')}
                  </Button>
                }
              />
            </Card>
          ) : (
            <div className="space-y-3.5">
              {filteredHostBays.map(({ host, cards }) => (
                <GpuHostBayCard
                  key={host.agent_id}
                  host={host}
                  visibleCards={cards}
                  nowMs={nowMs}
                  copiedKey={copiedKey}
                  liveSessionCount={liveSessionsByHost.get(host.agent_id) ?? 0}
                  onCopyCmd={(key, cmd) => void handleCopyCmd(key, cmd)}
                  onOpenTerminal={(agentId) =>
                    navigateTerminal({ tab: 'sessions', openDevice: agentId })
                  }
                  onQuickExec={(agentId) =>
                    navigateTerminal({ tab: 'exec', target: agentId })
                  }
                  onViewSessions={(agentId) =>
                    navigateTerminal({ tab: 'sessions', openDevice: agentId })
                  }
                />
              ))}
            </div>
          )}
        </div>
      ) : (
        <UsersUsagePanel
          range={usersRange}
          onRangeChange={setUsersRange}
          users={usersQuery.data?.users ?? []}
          fleetHosts={hosts}
          isLoading={usersQuery.isLoading}
          error={usersQuery.error instanceof Error ? usersQuery.error : null}
          onRetry={() => void usersQuery.refetch()}
        />
      )}
    </div>
  )
}
