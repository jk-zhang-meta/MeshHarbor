// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import type { HTMLAttributes, ReactNode, Ref } from 'react'
import { cn } from '@/lib/cn'

export type CardPadding = 'none' | 'sm' | 'md' | 'lg'

export interface CardProps extends HTMLAttributes<HTMLDivElement> {
  interactive?: boolean
  active?: boolean
  activeTone?: 'primary' | 'success'
  padding?: CardPadding
  ref?: Ref<HTMLDivElement>
}

const PADDING_CLASSES: Record<CardPadding, string> = {
  none: '',
  sm: 'p-3',
  md: 'p-4',
  lg: 'p-5',
}

export function Card({
  interactive = false,
  active = false,
  activeTone = 'primary',
  padding = 'md',
  className,
  ref,
  ...rest
}: CardProps) {
  return (
    <div
      ref={ref}
      className={cn(
        'rounded-[14px] border [background:var(--mh-surface)] [box-shadow:var(--mh-card-shadow)]',
        'transition-[border-color,box-shadow,background-color] duration-150 ease-out',
        active
          ? activeTone === 'success'
            ? '[border-color:var(--mh-success)] [box-shadow:0_0_0_1px_var(--mh-tonal-success),var(--mh-card-shadow)]'
            : '[border-color:var(--mh-primary)] [box-shadow:0_0_0_1px_var(--mh-tonal-primary),var(--mh-card-shadow)]'
          : '[border-color:var(--mh-hairline)]',
        interactive &&
          'cursor-pointer hover:[border-color:var(--mh-border-hover)] hover:[box-shadow:var(--mh-card-shadow-hover)]',
        PADDING_CLASSES[padding],
        className,
      )}
      {...rest}
    />
  )
}

export interface SectionTitleProps extends HTMLAttributes<HTMLHeadingElement> {
  action?: ReactNode
  children: ReactNode
}

export function SectionTitle({ action, children, className, ...rest }: SectionTitleProps) {
  if (action) {
    return (
      <div className={cn('mb-1.5 flex items-center justify-between gap-2 pl-1', className)}>
        <h2
          className="text-[12px] font-semibold tracking-[0.01em] [color:var(--mh-ink-muted)]"
          {...rest}
        >
          {children}
        </h2>
        <div className="shrink-0">{action}</div>
      </div>
    )
  }

  return (
    <h2
      className={cn(
        'mb-1.5 pl-1 text-[12px] font-semibold tracking-[0.01em] [color:var(--mh-ink-muted)]',
        className,
      )}
      {...rest}
    >
      {children}
    </h2>
  )
}

export interface InsetGroupProps extends HTMLAttributes<HTMLDivElement> {
  children: ReactNode
}

export function InsetGroup({ children, className, ...rest }: InsetGroupProps) {
  return (
    <div
      className={cn(
        'overflow-hidden rounded-[14px] border [border-color:var(--mh-hairline)] [background:var(--mh-surface)] [box-shadow:var(--mh-card-shadow)] divide-y divide-[var(--mh-hairline-subtle)]',
        className,
      )}
      {...rest}
    >
      {children}
    </div>
  )
}

export interface InsetRowProps extends Omit<HTMLAttributes<HTMLDivElement>, 'title'> {
  title: ReactNode
  description?: ReactNode
  icon?: ReactNode
  stacked?: boolean
  children?: ReactNode
}

export function InsetRow({
  title,
  description,
  icon,
  stacked = false,
  children,
  className,
  ...rest
}: InsetRowProps) {
  return (
    <div
      className={cn(
        'px-4 py-3',
        stacked ? 'flex flex-col gap-2.5' : 'flex items-center justify-between gap-4',
        className,
      )}
      {...rest}
    >
      <div className="flex min-w-0 items-start gap-2.5">
        {icon && (
          <span className="mt-0.5 shrink-0 [color:var(--mh-ink-muted)]">{icon}</span>
        )}
        <div className="min-w-0">
          <div className="text-[13px] font-medium leading-snug [color:var(--mh-ink)]">
            {title}
          </div>
          {description && (
            <div className="mt-0.5 text-[12px] leading-relaxed [color:var(--mh-ink-muted)]">
              {description}
            </div>
          )}
        </div>
      </div>
      {children !== undefined && children !== null && (
        <div
          className={cn(
            stacked ? 'w-full' : 'flex shrink-0 items-center justify-end gap-2',
          )}
        >
          {children}
        </div>
      )}
    </div>
  )
}

export interface PageHeaderProps {
  icon?: ReactNode
  title: ReactNode
  badge?: ReactNode
  subtitle?: ReactNode
  actions?: ReactNode
  className?: string
}

export function PageHeader({
  icon,
  title,
  badge,
  subtitle,
  actions,
  className,
}: PageHeaderProps) {
  return (
    <header
      className={cn(
        'mb-5 flex flex-wrap items-center justify-between gap-3',
        className,
      )}
    >
      <div className="flex min-w-0 items-center gap-3">
        {icon && (
          <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-[10px] [background:var(--mh-tonal-primary)] [color:var(--mh-primary-ink)]">
            {icon}
          </div>
        )}
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <h1 className="truncate text-[20px] font-semibold leading-tight tracking-[-0.02em] [color:var(--mh-ink)]">
              {title}
            </h1>
            {badge}
          </div>
          {subtitle && (
            <p className="mt-0.5 text-[12.5px] leading-snug [color:var(--mh-ink-muted)]">
              {subtitle}
            </p>
          )}
        </div>
      </div>
      {actions && (
        <div className="flex shrink-0 flex-wrap items-center gap-2">{actions}</div>
      )}
    </header>
  )
}
