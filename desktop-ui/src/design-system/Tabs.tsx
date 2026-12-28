// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import type { KeyboardEvent, ReactNode } from 'react'
import { cn } from '@/lib/cn'

export interface TabBarItem<T extends string> {
  value: T
  label: string
  icon?: ReactNode
  badge?: ReactNode
  disabled?: boolean
  testId?: string
}

export interface TabBarProps<T extends string> {
  value: T
  onChange: (value: T) => void
  items: ReadonlyArray<TabBarItem<T>>
  pending?: boolean
  ariaLabel?: string
  className?: string
  testId?: string
}

export function TabBar<T extends string>({
  value,
  onChange,
  items,
  pending = false,
  ariaLabel,
  className,
  testId,
}: TabBarProps<T>) {
  const handleKeyDown = (e: KeyboardEvent<HTMLButtonElement>, index: number) => {
    const enabled = items
      .map((item, idx) => ({ item, idx }))
      .filter(({ item }) => !item.disabled)
    if (enabled.length < 2) return

    let targetIdx: number | undefined
    if (e.key === 'ArrowRight' || e.key === 'ArrowLeft') {
      const pos = enabled.findIndex(({ idx }) => idx === index)
      if (pos === -1) return
      const delta = e.key === 'ArrowRight' ? 1 : -1
      targetIdx = (pos + delta + enabled.length) % enabled.length
    } else if (e.key === 'Home') {
      targetIdx = 0
    } else if (e.key === 'End') {
      targetIdx = enabled.length - 1
    } else {
      return
    }
    e.preventDefault()
    const next = enabled[targetIdx]
    if (next) onChange(next.item.value)
  }

  return (
    <div
      role="tablist"
      aria-label={ariaLabel}
      aria-busy={pending || undefined}
      data-testid={testId}
      className={cn(
        'relative flex items-center gap-1 overflow-x-auto border-b [border-color:var(--mh-hairline)] mh-scroll',
        className,
      )}
    >
      {pending && (
        <span
          aria-hidden="true"
          className="pointer-events-none absolute inset-x-0 top-0 h-[2px] animate-pulse [background:var(--mh-primary)] opacity-85"
        />
      )}
      {items.map((item, idx) => {
        const active = item.value === value
        return (
          <button
            key={item.value}
            type="button"
            role="tab"
            aria-selected={active}
            tabIndex={active ? 0 : -1}
            disabled={item.disabled}
            data-testid={item.testId}
            onClick={() => {
              if (!item.disabled && !active) onChange(item.value)
            }}
            onKeyDown={(e) => handleKeyDown(e, idx)}
            className={cn(
              'relative inline-flex h-[36px] shrink-0 items-center gap-1.5 rounded-t-[8px] px-3 text-[13px] whitespace-nowrap',
              'disabled:opacity-45 disabled:pointer-events-none',
              active
                ? 'font-semibold [color:var(--mh-primary-ink)]'
                : 'font-medium [color:var(--mh-ink-secondary)] hover:[background:var(--mh-tonal-neutral)] hover:[color:var(--mh-ink)]',
            )}
          >
            {item.icon}
            <span>{item.label}</span>
            {item.badge}
            {active && (
              <span
                aria-hidden="true"
                className="absolute inset-x-2.5 bottom-0 h-[2px] rounded-t-full [background:var(--mh-primary)]"
              />
            )}
          </button>
        )
      })}
    </div>
  )
}
