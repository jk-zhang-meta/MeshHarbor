// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { useId, type ReactNode } from 'react'
import * as SwitchPrimitive from '@radix-ui/react-switch'
import { cn } from '@/lib/cn'

export interface SwitchProps {
  checked?: boolean
  defaultChecked?: boolean
  onCheckedChange?: (checked: boolean) => void
  disabled?: boolean
  label?: ReactNode
  labelPosition?: 'left' | 'right'
  id?: string
  ariaLabel?: string
  className?: string
  testId?: string
}

export function Switch({
  checked,
  defaultChecked,
  onCheckedChange,
  disabled = false,
  label,
  labelPosition = 'right',
  id,
  ariaLabel,
  className,
  testId,
}: SwitchProps) {
  const autoId = useId()
  const switchId = id ?? autoId

  const control = (
    <SwitchPrimitive.Root
      id={switchId}
      checked={checked}
      defaultChecked={defaultChecked}
      onCheckedChange={onCheckedChange}
      disabled={disabled}
      aria-label={ariaLabel}
      data-testid={testId}
      className={cn(
        'relative inline-flex h-[22px] w-[38px] shrink-0 items-center rounded-full p-[2px]',
        '[background:var(--mh-switch-off)] data-[state=checked]:[background:var(--mh-primary)]',
        'transition-colors duration-150 ease-out',
        'disabled:opacity-45 disabled:cursor-not-allowed',
        !label && className,
      )}
    >
      <SwitchPrimitive.Thumb
        className={cn(
          'pointer-events-none block h-[18px] w-[18px] rounded-full bg-white',
          '[box-shadow:0_1px_3px_rgba(0,0,0,0.24),0_0_0_0.5px_rgba(0,0,0,0.06)]',
          'transition-transform duration-150 ease-out translate-x-0 data-[state=checked]:translate-x-[16px]',
        )}
      />
    </SwitchPrimitive.Root>
  )

  if (!label) return control

  return (
    <label
      htmlFor={switchId}
      className={cn(
        'inline-flex items-center gap-2 select-none text-[12.5px] [color:var(--mh-ink-secondary)]',
        disabled ? 'cursor-default opacity-55' : 'cursor-pointer hover:[color:var(--mh-ink)]',
        className,
      )}
    >
      {labelPosition === 'left' && <span>{label}</span>}
      {control}
      {labelPosition === 'right' && <span>{label}</span>}
    </label>
  )
}
