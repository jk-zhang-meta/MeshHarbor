// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import {
  Component,
  createContext,
  useCallback,
  useContext,
  useMemo,
  useRef,
  useState,
  type ErrorInfo,
  type ReactNode,
} from 'react'
import {
  AlertCircle,
  AlertTriangle,
  CheckCircle2,
  Info,
  RotateCcw,
  X,
} from 'lucide-react'
import { cn } from '@/lib/cn'
import { Button } from './Button'

export type AlertTone = 'info' | 'success' | 'warning' | 'error'

export interface AlertBannerProps {
  tone: AlertTone
  title?: ReactNode
  children: ReactNode
  action?: ReactNode
  onClose?: () => void
  className?: string
  testId?: string
}

const ALERT_STYLES: Record<AlertTone, string> = {
  info: '[background:var(--mh-tonal-primary)] [color:var(--mh-primary-ink)]',
  success: '[background:var(--mh-tonal-success)] [color:var(--mh-success-ink)]',
  warning: '[background:var(--mh-tonal-warning)] [color:var(--mh-warning-ink)]',
  error: '[background:var(--mh-tonal-error)] [color:var(--mh-error-ink)]',
}

function ToneIcon({ tone }: { tone: AlertTone }) {
  const cls = 'mt-0.5 h-[15px] w-[15px] shrink-0'
  switch (tone) {
    case 'success':
      return <CheckCircle2 className={cls} aria-hidden="true" />
    case 'warning':
      return <AlertTriangle className={cls} aria-hidden="true" />
    case 'error':
      return <AlertCircle className={cls} aria-hidden="true" />
    default:
      return <Info className={cls} aria-hidden="true" />
  }
}

export function AlertBanner({
  tone,
  title,
  children,
  action,
  onClose,
  className,
  testId,
}: AlertBannerProps) {
  return (
    <div
      role={tone === 'error' || tone === 'warning' ? 'alert' : 'status'}
      data-testid={testId}
      className={cn(
        'flex items-start gap-2.5 rounded-[11px] px-3.5 py-2.5 text-[12.5px] leading-relaxed',
        ALERT_STYLES[tone],
        className,
      )}
    >
      <ToneIcon tone={tone} />
      <div className="min-w-0 flex-1">
        {title && <div className="font-semibold">{title}</div>}
        <div className={cn(title && 'mt-0.5 opacity-95')}>{children}</div>
      </div>
      {action && <div className="shrink-0">{action}</div>}
      {onClose && (
        <button
          type="button"
          onClick={onClose}
          aria-label="Dismiss"
          className="ml-1 flex h-6 w-6 shrink-0 items-center justify-center rounded-full opacity-75 transition-opacity hover:opacity-100"
        >
          <X className="h-[13px] w-[13px]" aria-hidden="true" />
        </button>
      )}
    </div>
  )
}

export interface LoadingShellProps {
  label?: string
  compact?: boolean
  testId?: string
  className?: string
}

export function LoadingShell({
  label,
  compact = false,
  testId,
  className,
}: LoadingShellProps) {
  const size = compact ? 18 : 24
  return (
    <div
      role="status"
      aria-live="polite"
      data-testid={testId}
      className={cn(
        'flex flex-col items-center justify-center gap-2.5 text-center',
        compact ? 'py-5' : 'py-14',
        className,
      )}
    >
      <svg
        width={size}
        height={size}
        viewBox="0 0 24 24"
        fill="none"
        aria-hidden="true"
        className="mh-spin [color:var(--mh-primary)]"
      >
        <circle
          cx="12"
          cy="12"
          r="9"
          stroke="currentColor"
          strokeOpacity="0.2"
          strokeWidth="2.5"
        />
        <path
          d="M21 12a9 9 0 0 0-9-9"
          stroke="currentColor"
          strokeWidth="2.5"
          strokeLinecap="round"
        />
      </svg>
      {label && (
        <span className="text-[12.5px] font-medium [color:var(--mh-ink-muted)]">{label}</span>
      )}
    </div>
  )
}

export interface EmptyStateProps {
  icon: ReactNode
  title: ReactNode
  description?: ReactNode
  action?: ReactNode
  compact?: boolean
  className?: string
  testId?: string
}

export function EmptyState({
  icon,
  title,
  description,
  action,
  compact = false,
  className,
  testId,
}: EmptyStateProps) {
  return (
    <div
      data-testid={testId}
      className={cn(
        'flex flex-col items-center justify-center text-center',
        compact ? 'px-4 py-7' : 'px-6 py-12',
        className,
      )}
    >
      <div className="mb-3 flex h-11 w-11 items-center justify-center rounded-[12px] [background:var(--mh-tonal-neutral)] [color:var(--mh-ink-muted)]">
        {icon}
      </div>
      <div className="text-[14px] font-semibold [color:var(--mh-ink)]">{title}</div>
      {description && (
        <p className="mt-1 max-w-[360px] text-[12.5px] leading-relaxed [color:var(--mh-ink-muted)]">
          {description}
        </p>
      )}
      {action && <div className="mt-4">{action}</div>}
    </div>
  )
}

export interface ErrorBoundaryProps {
  children: ReactNode
  title?: string
  retryLabel?: string
  fallback?: (error: Error, reset: () => void) => ReactNode
  onError?: (error: Error, info: ErrorInfo) => void
  resetKeys?: ReadonlyArray<unknown>
}

interface ErrorBoundaryState {
  error: Error | null
}

function isZhDocument(): boolean {
  if (typeof document === 'undefined') return true
  const lang = (document.documentElement.lang || '').toLowerCase()
  return !lang || lang.startsWith('zh')
}

export class ErrorBoundary extends Component<ErrorBoundaryProps, ErrorBoundaryState> {
  override state: ErrorBoundaryState = { error: null }

  static getDerivedStateFromError(error: Error): ErrorBoundaryState {
    return { error }
  }

  override componentDidCatch(error: Error, info: ErrorInfo): void {
    this.props.onError?.(error, info)
  }

  override componentDidUpdate(prevProps: ErrorBoundaryProps): void {
    if (!this.state.error) return
    const prev = prevProps.resetKeys
    const next = this.props.resetKeys
    if (!prev || !next) return
    if (prev.length !== next.length || prev.some((v, idx) => !Object.is(v, next[idx]))) {
      this.setState({ error: null })
    }
  }

  private readonly reset = (): void => {
    this.setState({ error: null })
  }

  override render(): ReactNode {
    const { error } = this.state
    if (!error) return this.props.children
    if (this.props.fallback) return this.props.fallback(error, this.reset)

    const zh = isZhDocument()
    const title = this.props.title ?? (zh ? '页面渲染出现异常' : 'View encountered an error')
    const retry = this.props.retryLabel ?? (zh ? '重新加载' : 'Retry')
    const hint = zh
      ? '该模块已安全隔离，不影响其他功能运行。'
      : 'This view was isolated safely without affecting other panels.'

    return (
      <div
        role="alert"
        className="my-4 rounded-[14px] border [border-color:var(--mh-hairline)] [background:var(--mh-surface)] [box-shadow:var(--mh-card-shadow)] p-6 text-center"
      >
        <div className="mx-auto mb-3 flex h-10 w-10 items-center justify-center rounded-[11px] [background:var(--mh-tonal-error)] [color:var(--mh-error-ink)]">
          <AlertCircle className="h-5 w-5" aria-hidden="true" />
        </div>
        <h2 className="text-[14.5px] font-semibold [color:var(--mh-ink)]">{title}</h2>
        <p className="mt-1 text-[12.5px] [color:var(--mh-ink-muted)]">{hint}</p>
        {error.message && (
          <pre className="mx-auto mt-3 max-w-[520px] overflow-x-auto rounded-[9px] [background:var(--mh-surface-subtle)] px-3 py-2 text-left text-[11.5px] mh-mono [color:var(--mh-error-ink)]">
            {error.message}
          </pre>
        )}
        <div className="mt-4">
          <Button
            variant="secondary"
            size="sm"
            icon={<RotateCcw className="h-[13px] w-[13px]" aria-hidden="true" />}
            onClick={this.reset}
          >
            {retry}
          </Button>
        </div>
      </div>
    )
  }
}

export interface ToastItem {
  id: number
  tone: AlertTone
  message: string
}

export interface ToastApi {
  success: (message: string, durationMs?: number) => number
  error: (message: string, durationMs?: number) => number
  info: (message: string, durationMs?: number) => number
  warning: (message: string, durationMs?: number) => number
  dismiss: (id: number) => void
}

const NOOP_TOAST: ToastApi = {
  success: () => 0,
  error: () => 0,
  info: () => 0,
  warning: () => 0,
  dismiss: () => undefined,
}

const ToastContext = createContext<ToastApi>(NOOP_TOAST)

const TOAST_ICON_COLOR: Record<AlertTone, string> = {
  info: '[color:var(--mh-primary)]',
  success: '[color:var(--mh-success)]',
  warning: '[color:var(--mh-warning)]',
  error: '[color:var(--mh-error)]',
}

export interface ToastProviderProps {
  children: ReactNode
}

export function ToastProvider({ children }: ToastProviderProps) {
  const [items, setItems] = useState<ToastItem[]>([])
  const idRef = useRef(1)
  const timersRef = useRef<Map<number, ReturnType<typeof setTimeout>>>(new Map())

  const dismiss = useCallback((id: number) => {
    const timer = timersRef.current.get(id)
    if (timer !== undefined) {
      clearTimeout(timer)
      timersRef.current.delete(id)
    }
    setItems((prev) => prev.filter((item) => item.id !== id))
  }, [])

  const push = useCallback(
    (tone: AlertTone, message: string, durationMs?: number): number => {
      const id = idRef.current++
      setItems((prev) => [...prev.slice(-3), { id, tone, message }])
      const ttl = durationMs ?? (tone === 'error' ? 5000 : 3400)
      if (ttl > 0) {
        const timer = setTimeout(() => {
          timersRef.current.delete(id)
          setItems((prev) => prev.filter((item) => item.id !== id))
        }, ttl)
        timersRef.current.set(id, timer)
      }
      return id
    },
    [],
  )

  const api = useMemo<ToastApi>(
    () => ({
      success: (msg, ms) => push('success', msg, ms),
      error: (msg, ms) => push('error', msg, ms),
      info: (msg, ms) => push('info', msg, ms),
      warning: (msg, ms) => push('warning', msg, ms),
      dismiss,
    }),
    [push, dismiss],
  )

  return (
    <ToastContext.Provider value={api}>
      {children}
      <div
        aria-live="polite"
        aria-atomic="false"
        className="pointer-events-none fixed bottom-4 right-4 z-[60] flex max-w-[360px] flex-col items-end gap-2"
      >
        {items.map((item) => (
          <div
            key={item.id}
            role={item.tone === 'error' ? 'alert' : 'status'}
            className={cn(
              'pointer-events-auto mh-fade-in flex max-w-full items-center gap-2.5 rounded-[12px] border px-3.5 py-2.5',
              '[border-color:var(--mh-border-strong)] [background:var(--mh-surface)] [box-shadow:var(--mh-overlay-shadow)]',
              'text-[12.5px] font-medium [color:var(--mh-ink)]',
            )}
          >
            <span className={cn('shrink-0', TOAST_ICON_COLOR[item.tone])}>
              <ToneIcon tone={item.tone} />
            </span>
            <span className="min-w-0 break-words leading-snug">{item.message}</span>
            <button
              type="button"
              onClick={() => dismiss(item.id)}
              aria-label="Close"
              className="ml-1 flex h-5 w-5 shrink-0 items-center justify-center rounded-full [color:var(--mh-ink-muted)] hover:[background:var(--mh-tonal-neutral)] hover:[color:var(--mh-ink)]"
            >
              <X className="h-[11px] w-[11px]" aria-hidden="true" />
            </button>
          </div>
        ))}
      </div>
    </ToastContext.Provider>
  )
}

export function useToast(): ToastApi {
  return useContext(ToastContext)
}
