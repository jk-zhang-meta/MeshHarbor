// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import type { ButtonHTMLAttributes, ReactNode, Ref } from 'react'
import { cn } from '@/lib/cn'

export type ButtonVariant =
  | 'primary'
  | 'secondary'
  | 'tonal'
  | 'ghost'
  | 'danger'
  | 'danger-tonal'

export type ButtonSize = 'xs' | 'sm' | 'md'

export interface ButtonProps
  extends Omit<ButtonHTMLAttributes<HTMLButtonElement>, 'children'> {
  variant?: ButtonVariant
  size?: ButtonSize
  loading?: boolean
  icon?: ReactNode
  iconRight?: ReactNode
  block?: boolean
  children?: ReactNode
  ref?: Ref<HTMLButtonElement>
}

const VARIANT_CLASSES: Record<ButtonVariant, string> = {
  primary:
    'border-transparent [background:var(--mh-primary)] [color:#ffffff] [box-shadow:0_1px_2px_rgba(0,0,0,0.14),inset_0_0.5px_0_rgba(255,255,255,0.28)] hover:[background:var(--mh-primary-hover)] active:brightness-95',
  secondary:
    '[border-color:var(--mh-border-strong)] [background:var(--mh-surface)] [[data-mh-theme=dark]_&]:[background:var(--mh-surface-subtle)] [color:var(--mh-ink)] [box-shadow:var(--mh-btn-shadow)] hover:[background:var(--mh-surface-hover)]',
  tonal:
    'border-transparent [background:var(--mh-tonal-primary)] [color:var(--mh-primary-ink)] hover:[background:var(--mh-tonal-primary-hover)]',
  ghost:
    'border-transparent bg-transparent [color:var(--mh-ink-secondary)] hover:[background:var(--mh-tonal-neutral)] hover:[color:var(--mh-ink)]',
  danger:
    'border-transparent [background:var(--mh-error)] [color:#ffffff] [box-shadow:0_1px_2px_rgba(0,0,0,0.14),inset_0_0.5px_0_rgba(255,255,255,0.22)] hover:brightness-95 active:brightness-90',
  'danger-tonal':
    'border-transparent [background:var(--mh-tonal-error)] [color:var(--mh-error-ink)] hover:brightness-95',
}

const SIZE_CLASSES: Record<ButtonSize, { default: string; iconOnly: string }> = {
  xs: {
    default: 'h-6 px-2 text-[11.5px] gap-1 rounded-[7px]',
    iconOnly: 'h-6 w-6 px-0 text-[11.5px] rounded-[7px]',
  },
  sm: {
    default: 'h-[30px] px-2.5 text-[12.5px] gap-1.5 rounded-[8px]',
    iconOnly: 'h-[30px] w-[30px] px-0 text-[12.5px] rounded-[8px]',
  },
  md: {
    default: 'h-[34px] px-3.5 text-[13px] gap-1.5 rounded-[9px]',
    iconOnly: 'h-[34px] w-[34px] px-0 text-[13px] rounded-[9px]',
  },
}

function InlineSpinner() {
  return (
    <svg
      className="h-[13px] w-[13px] shrink-0 mh-spin"
      viewBox="0 0 16 16"
      fill="none"
      aria-hidden="true"
    >
      <circle
        cx="8"
        cy="8"
        r="6"
        stroke="currentColor"
        strokeOpacity="0.25"
        strokeWidth="2"
      />
      <path
        d="M14 8a6 6 0 0 0-6-6"
        stroke="currentColor"
        strokeWidth="2"
        strokeLinecap="round"
      />
    </svg>
  )
}

export function Button({
  variant = 'secondary',
  size = 'md',
  loading = false,
  icon,
  iconRight,
  block = false,
  type = 'button',
  disabled,
  className,
  children,
  ref,
  ...rest
}: ButtonProps) {
  const hasLabel = children !== undefined && children !== null && children !== false
  const isIconOnly = !hasLabel && Boolean(icon || iconRight || loading)

  return (
    <button
      ref={ref}
      type={type}
      disabled={disabled || loading}
      aria-busy={loading || undefined}
      className={cn(
        'inline-flex items-center justify-center border font-medium leading-none whitespace-nowrap shrink-0',
        'transition-[background-color,border-color,color,box-shadow,filter,transform] duration-150 ease-out',
        'active:scale-[0.985] disabled:opacity-45 disabled:pointer-events-none',
        VARIANT_CLASSES[variant],
        isIconOnly ? SIZE_CLASSES[size].iconOnly : SIZE_CLASSES[size].default,
        block && 'w-full',
        className,
      )}
      {...rest}
    >
      {loading ? <InlineSpinner /> : icon}
      {hasLabel && children}
      {iconRight}
    </button>
  )
}
