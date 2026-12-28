// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import type { KeyboardEvent, ReactNode } from 'react'
import { cn } from '@/lib/cn'

export interface SegmentedOption<T extends string> {
  value: T
  label: ReactNode
  icon?: ReactNode
  badge?: ReactNode
  disabled?: boolean
  testId?: string
}

export interface SegmentedControlProps<T extends string> {
  value: T
  onChange: (value: T) => void
  options: ReadonlyArray<SegmentedOption<T>>
  size?: 'sm' | 'md'
  ariaLabel?: string
  fullWidth?: boolean
  className?: string
  testId?: string
}

export function SegmentedControl<T extends string>({
  value,
  onChange,
  options,
  size = 'md',
  ariaLabel,
  fullWidth = false,
  className,
  testId,
}: SegmentedControlProps<T>) {
  const handleKeyDown = (e: KeyboardEvent<HTMLButtonElement>, index: number) => {
    if (e.key !== 'ArrowRight' && e.key !== 'ArrowLeft') return
    const enabled = options
      .map((opt, idx) => ({ opt, idx }))
      .filter(({ opt }) => !opt.disabled)
    if (enabled.length < 2) return
    e.preventDefault()
    const pos = enabled.findIndex(({ idx }) => idx === index)
    if (pos === -1) return
    const delta = e.key === 'ArrowRight' ? 1 : -1
    const next = enabled[(pos + delta + enabled.length) % enabled.length]
    if (next) onChange(next.opt.value)
  }

  return (
    <div
      role="radiogroup"
      aria-label={ariaLabel}
      data-testid={testId}
      className={cn(
        'inline-flex items-center rounded-[9px] p-[2.5px] [background:var(--mh-seg-track)]',
        fullWidth && 'w-full',
        className,
      )}
    >
      {options.map((opt, idx) => {
        const active = opt.value === value
        return (
          <button
            key={opt.value}
            type="button"
            role="radio"
            aria-checked={active}
            disabled={opt.disabled}
            data-testid={opt.testId}
            onClick={() => {
              if (!opt.disabled && !active) onChange(opt.value)
            }}
            onKeyDown={(e) => handleKeyDown(e, idx)}
            className={cn(
              'inline-flex items-center justify-center whitespace-nowrap transition-[background-color,color,box-shadow] duration-150 ease-out',
              'disabled:opacity-45 disabled:pointer-events-none',
              fullWidth && 'flex-1',
              size === 'sm'
                ? 'h-[26px] gap-1 rounded-[6.5px] px-2.5 text-[12px]'
                : 'h-[30px] gap-1.5 rounded-[7px] px-3 text-[12.5px]',
              active
                ? 'font-medium [background:var(--mh-seg-thumb)] [color:var(--mh-seg-thumb-ink)] [box-shadow:var(--mh-seg-thumb-shadow)]'
                : 'font-normal bg-transparent [color:var(--mh-ink-secondary)] hover:[color:var(--mh-ink)]',
            )}
          >
            {opt.icon}
            <span>{opt.label}</span>
            {opt.badge}
          </button>
        )
      })}
    </div>
  )
}
