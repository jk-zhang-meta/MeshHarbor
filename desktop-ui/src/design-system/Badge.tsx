// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import type { HTMLAttributes, ReactNode } from 'react'
import { cn } from '@/lib/cn'

export type PresenceStatus = 'online' | 'reconnecting' | 'stale' | 'offline'

export interface PresencePillProps {
  status: PresenceStatus
  label: string
  className?: string
  title?: string
  testId?: string
}

const PRESENCE_PILL_STYLE: Record<PresenceStatus, string> = {
  online: '[background:var(--mh-tonal-success)] [color:var(--mh-success-ink)]',
  reconnecting: '[background:var(--mh-tonal-primary)] [color:var(--mh-primary-ink)]',
  stale: '[background:var(--mh-tonal-warning)] [color:var(--mh-warning-ink)]',
  offline: '[background:var(--mh-tonal-neutral)] [color:var(--mh-ink-muted)]',
}

const PRESENCE_DOT_STYLE: Record<PresenceStatus, string> = {
  online:
    '[background:var(--mh-success)] [box-shadow:0_0_0_2.5px_var(--mh-tonal-success)] animate-pulse',
  reconnecting:
    '[background:var(--mh-primary)] [box-shadow:0_0_0_2.5px_var(--mh-tonal-primary)] animate-pulse',
  stale:
    '[background:var(--mh-warning)] [box-shadow:0_0_0_2.5px_var(--mh-tonal-warning)]',
  offline: 'bg-transparent border-[1.5px] [border-color:var(--mh-ink-muted)]',
}

export function PresencePill({
  status,
  label,
  className,
  title,
  testId,
}: PresencePillProps) {
  return (
    <span
      title={title}
      data-testid={testId}
      className={cn(
        'inline-flex items-center gap-1.5 rounded-full px-2.5 py-[3px] text-[11.5px] font-medium leading-none whitespace-nowrap',
        PRESENCE_PILL_STYLE[status],
        className,
      )}
    >
      <span
        aria-hidden="true"
        className={cn('h-[6.5px] w-[6.5px] shrink-0 rounded-full', PRESENCE_DOT_STYLE[status])}
      />
      {label}
    </span>
  )
}

export type BadgeTone = 'neutral' | 'primary' | 'success' | 'warning' | 'error'

export interface BadgeProps extends HTMLAttributes<HTMLSpanElement> {
  tone?: BadgeTone
  mono?: boolean
  size?: 'xs' | 'sm'
  /** Safely ellipsizes label text inside a child blockified span so inline-flex badges never hard-clip glyphs. */
  truncate?: boolean
  children: ReactNode
}

const BADGE_TONE_CLASSES: Record<BadgeTone, string> = {
  neutral: '[background:var(--mh-tonal-neutral)] [color:var(--mh-ink-secondary)]',
  primary: '[background:var(--mh-tonal-primary)] [color:var(--mh-primary-ink)]',
  success: '[background:var(--mh-tonal-success)] [color:var(--mh-success-ink)]',
  warning: '[background:var(--mh-tonal-warning)] [color:var(--mh-warning-ink)]',
  error: '[background:var(--mh-tonal-error)] [color:var(--mh-error-ink)]',
}

export function Badge({
  tone = 'neutral',
  mono = false,
  size = 'sm',
  truncate = false,
  className,
  children,
  ...rest
}: BadgeProps) {
  const hasTruncateClass = typeof className === 'string' && /\btruncate\b/.test(className)
  const shouldTruncate = truncate || hasTruncateClass
  const sanitizedClassName =
    hasTruncateClass && typeof className === 'string'
      ? className.replace(/\btruncate\b/g, '').trim()
      : className

  return (
    <span
      className={cn(
        'inline-flex items-center gap-1 rounded-full font-medium leading-[1.25] whitespace-nowrap',
        size === 'xs' ? 'px-1.5 py-[1.5px] text-[10.5px]' : 'px-2 py-[2.5px] text-[11.5px]',
        BADGE_TONE_CLASSES[tone],
        mono && 'mh-mono',
        shouldTruncate && 'min-w-0 max-w-full overflow-hidden',
        sanitizedClassName,
      )}
      {...rest}
    >
      {shouldTruncate ? (
        <span className="min-w-0 truncate leading-[1.25]">{children}</span>
      ) : (
        children
      )}
    </span>
  )
}

export type LatencyMode = 'mesh' | 'vpn'

export interface LatencyPillProps {
  ms: number | null | undefined
  failed?: boolean
  stalled?: boolean
  pathLabel?: string
  statusText?: string
  onClick?: () => void
  probing?: boolean
  mode?: LatencyMode
  className?: string
  title?: string
  testId?: string
}

type LatencyGrade = 'good' | 'mid' | 'warn' | 'error' | 'idle'

function classifyLatency(
  ms: number | null | undefined,
  failed: boolean,
  stalled: boolean,
  mode: LatencyMode,
): LatencyGrade {
  // Strict zero-false-red: red is ONLY for explicit timeout/failure/stalled states.
  if (failed || stalled) return 'error'
  if (ms === null || ms === undefined || !Number.isFinite(ms) || ms < 0) return 'idle'
  if (mode === 'vpn') {
    if (ms <= 120) return 'good'
    if (ms <= 260) return 'mid'
    return 'warn'
  }
  if (ms <= 60) return 'good'
  if (ms <= 160) return 'mid'
  return 'warn'
}

const LATENCY_GRADE_STYLE: Record<LatencyGrade, { pill: string; dot: string }> = {
  good: {
    pill: '[background:var(--mh-tonal-success)] [color:var(--mh-success-ink)]',
    dot: '[background:var(--mh-success)]',
  },
  mid: {
    pill: '[background:var(--mh-tonal-primary)] [color:var(--mh-primary-ink)]',
    dot: '[background:var(--mh-primary)]',
  },
  warn: {
    pill: '[background:var(--mh-tonal-warning)] [color:var(--mh-warning-ink)]',
    dot: '[background:var(--mh-warning)]',
  },
  error: {
    pill: '[background:var(--mh-tonal-error)] [color:var(--mh-error-ink)]',
    dot: '[background:var(--mh-error)]',
  },
  idle: {
    pill: '[background:var(--mh-tonal-neutral)] [color:var(--mh-ink-muted)]',
    dot: '[background:var(--mh-ink-muted)] opacity-60',
  },
}

export function LatencyPill({
  ms,
  failed = false,
  stalled = false,
  pathLabel,
  statusText,
  onClick,
  probing = false,
  mode = 'mesh',
  className,
  title,
  testId,
}: LatencyPillProps) {
  const grade: LatencyGrade = probing ? 'mid' : classifyLatency(ms, failed, stalled, mode)
  const validMs = typeof ms === 'number' && Number.isFinite(ms) && ms >= 0
  const metricText = probing
    ? validMs
      ? `${Math.round(ms)} ms`
      : '…'
    : failed
      ? (statusText ?? '×')
      : stalled
        ? (statusText ?? (validMs ? `! ${Math.round(ms)} ms` : '!'))
        : validMs
          ? `${Math.round(ms)} ms`
          : '—'

  const classes = cn(
    'inline-flex items-center gap-1.5 rounded-full px-2 py-[3px] text-[11.5px] font-medium leading-none whitespace-nowrap transition-[filter,transform] duration-150',
    LATENCY_GRADE_STYLE[grade].pill,
    onClick && 'hover:brightness-95 active:scale-[0.98]',
    className,
  )

  const content = (
    <>
      {probing ? (
        <svg
          className="h-[10px] w-[10px] shrink-0 mh-spin"
          viewBox="0 0 16 16"
          fill="none"
          aria-hidden="true"
        >
          <circle cx="8" cy="8" r="6" stroke="currentColor" strokeOpacity="0.28" strokeWidth="2.4" />
          <path d="M14 8a6 6 0 0 0-6-6" stroke="currentColor" strokeWidth="2.4" strokeLinecap="round" />
        </svg>
      ) : (
        <span
          aria-hidden="true"
          className={cn('h-[5.5px] w-[5.5px] shrink-0 rounded-full', LATENCY_GRADE_STYLE[grade].dot)}
        />
      )}
      {pathLabel && <span className="font-normal opacity-85">{pathLabel}</span>}
      <span className="mh-mono">{metricText}</span>
    </>
  )

  if (onClick) {
    return (
      <button
        type="button"
        onClick={onClick}
        disabled={probing}
        title={title}
        data-testid={testId}
        className={classes}
      >
        {content}
      </button>
    )
  }

  return (
    <span title={title} data-testid={testId} className={classes}>
      {content}
    </span>
  )
}
