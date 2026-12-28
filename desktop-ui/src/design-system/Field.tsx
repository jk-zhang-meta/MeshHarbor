// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import {
  useEffect,
  useId,
  useRef,
  useState,
  type InputHTMLAttributes,
  type ReactNode,
  type Ref,
  type SelectHTMLAttributes,
  type TextareaHTMLAttributes,
} from 'react'
import { Check, ChevronDown, Minus, Search, X } from 'lucide-react'
import { cn } from '@/lib/cn'

export type FieldSize = 'sm' | 'md'

const FIELD_BASE =
  'w-full rounded-[9px] border [background:var(--mh-surface)] [color:var(--mh-ink)] ' +
  'placeholder:[color:var(--mh-ink-muted)] ' +
  'transition-[border-color,box-shadow,background-color] duration-150 ease-out ' +
  'focus:outline-none focus:[border-color:var(--mh-primary)] focus:[box-shadow:0_0_0_3px_var(--mh-tonal-primary)] ' +
  'disabled:opacity-50 disabled:cursor-not-allowed'

export interface InputProps
  extends Omit<InputHTMLAttributes<HTMLInputElement>, 'size'> {
  size?: FieldSize
  mono?: boolean
  error?: boolean
  leading?: ReactNode
  trailing?: ReactNode
  ref?: Ref<HTMLInputElement>
}

export function Input({
  size = 'md',
  mono = false,
  error = false,
  leading,
  trailing,
  className,
  ref,
  ...rest
}: InputProps) {
  const heightCls = size === 'sm' ? 'h-[30px] text-[12.5px]' : 'h-[34px] text-[13px]'
  const borderCls = error
    ? '[border-color:var(--mh-error)] focus:[border-color:var(--mh-error)] focus:[box-shadow:0_0_0_3px_var(--mh-tonal-error)]'
    : '[border-color:var(--mh-border-strong)] hover:[border-color:var(--mh-border-hover)]'

  if (!leading && !trailing) {
    return (
      <input
        ref={ref}
        className={cn(FIELD_BASE, heightCls, borderCls, 'px-3', mono && 'mh-mono', className)}
        {...rest}
      />
    )
  }

  return (
    <div className={cn('relative flex w-full items-center', className)}>
      {leading && (
        <span className="pointer-events-none absolute left-2.5 flex items-center [color:var(--mh-ink-muted)]">
          {leading}
        </span>
      )}
      <input
        ref={ref}
        className={cn(
          FIELD_BASE,
          heightCls,
          borderCls,
          leading ? 'pl-8' : 'pl-3',
          trailing ? 'pr-8' : 'pr-3',
          mono && 'mh-mono',
        )}
        {...rest}
      />
      {trailing && (
        <span className="absolute right-2 flex items-center [color:var(--mh-ink-muted)]">
          {trailing}
        </span>
      )}
    </div>
  )
}

export interface SearchInputProps {
  value: string
  onChange: (value: string) => void
  placeholder?: string
  onClear?: () => void
  clearLabel?: string
  disabled?: boolean
  autoFocus?: boolean
  size?: FieldSize
  className?: string
  ariaLabel?: string
  testId?: string
}

export function SearchInput({
  value,
  onChange,
  placeholder,
  onClear,
  clearLabel = 'Clear',
  disabled = false,
  autoFocus = false,
  size = 'md',
  className,
  ariaLabel,
  testId,
}: SearchInputProps) {
  const composingRef = useRef(false)
  const inputRef = useRef<HTMLInputElement>(null)
  const [draft, setDraft] = useState(value)

  useEffect(() => {
    if (!composingRef.current) {
      setDraft(value)
    }
  }, [value])

  const heightCls = size === 'sm' ? 'h-[30px] text-[12.5px]' : 'h-[34px] text-[13px]'

  return (
    <div className={cn('relative flex w-full items-center', className)}>
      <Search
        className="pointer-events-none absolute left-2.5 h-[14px] w-[14px] [color:var(--mh-ink-muted)]"
        aria-hidden="true"
      />
      <input
        ref={inputRef}
        type="search"
        value={draft}
        disabled={disabled}
        autoFocus={autoFocus}
        placeholder={placeholder}
        aria-label={ariaLabel ?? placeholder}
        data-testid={testId}
        onCompositionStart={() => {
          composingRef.current = true
        }}
        onCompositionEnd={(e) => {
          composingRef.current = false
          const next = e.currentTarget.value
          setDraft(next)
          onChange(next)
        }}
        onChange={(e) => {
          const next = e.currentTarget.value
          setDraft(next)
          if (!composingRef.current) {
            onChange(next)
          }
        }}
        className={cn(
          FIELD_BASE,
          heightCls,
          '[border-color:var(--mh-border-strong)] hover:[border-color:var(--mh-border-hover)]',
          'pl-8 pr-7 [&::-webkit-search-cancel-button]:hidden',
        )}
      />
      {draft.length > 0 && !disabled && (
        <button
          type="button"
          aria-label={clearLabel}
          onClick={() => {
            composingRef.current = false
            setDraft('')
            onChange('')
            onClear?.()
            inputRef.current?.focus()
          }}
          className="absolute right-2 flex h-[18px] w-[18px] items-center justify-center rounded-full [color:var(--mh-ink-muted)] hover:[background:var(--mh-tonal-neutral)] hover:[color:var(--mh-ink)]"
        >
          <X className="h-[12px] w-[12px]" aria-hidden="true" />
        </button>
      )}
    </div>
  )
}

export interface TextareaProps extends TextareaHTMLAttributes<HTMLTextAreaElement> {
  mono?: boolean
  error?: boolean
  ref?: Ref<HTMLTextAreaElement>
}

export function Textarea({
  mono = false,
  error = false,
  rows = 3,
  className,
  ref,
  ...rest
}: TextareaProps) {
  return (
    <textarea
      ref={ref}
      rows={rows}
      className={cn(
        FIELD_BASE,
        'px-3 py-2 text-[13px] leading-relaxed mh-scroll',
        error
          ? '[border-color:var(--mh-error)] focus:[border-color:var(--mh-error)] focus:[box-shadow:0_0_0_3px_var(--mh-tonal-error)]'
          : '[border-color:var(--mh-border-strong)] hover:[border-color:var(--mh-border-hover)]',
        mono && 'mh-mono text-[12px]',
        className,
      )}
      {...rest}
    />
  )
}

export interface SelectOption {
  value: string
  label: string
  disabled?: boolean
}

export interface SelectProps
  extends Omit<SelectHTMLAttributes<HTMLSelectElement>, 'size'> {
  size?: FieldSize
  options?: ReadonlyArray<SelectOption>
  error?: boolean
  ref?: Ref<HTMLSelectElement>
}

export function Select({
  size = 'md',
  options,
  error = false,
  children,
  className,
  ref,
  ...rest
}: SelectProps) {
  const heightCls = size === 'sm' ? 'h-[30px] text-[12.5px]' : 'h-[34px] text-[13px]'
  const borderCls = error
    ? '[border-color:var(--mh-error)] focus:[border-color:var(--mh-error)] focus:[box-shadow:0_0_0_3px_var(--mh-tonal-error)]'
    : '[border-color:var(--mh-border-strong)] hover:[border-color:var(--mh-border-hover)]'

  return (
    <div className={cn('relative inline-flex w-full min-w-0 items-center', className)}>
      <select
        ref={ref}
        className={cn(
          FIELD_BASE,
          heightCls,
          borderCls,
          'min-w-0 truncate appearance-none pl-3 pr-8 cursor-pointer [box-shadow:var(--mh-btn-shadow)]',
        )}
        {...rest}
      >
        {options
          ? options.map((opt) => (
              <option key={opt.value} value={opt.value} disabled={opt.disabled}>
                {opt.label}
              </option>
            ))
          : children}
      </select>
      <ChevronDown
        className="pointer-events-none absolute right-2.5 h-[14px] w-[14px] [color:var(--mh-ink-muted)]"
        aria-hidden="true"
      />
    </div>
  )
}

export interface CheckboxProps
  extends Omit<InputHTMLAttributes<HTMLInputElement>, 'type' | 'onChange'> {
  label?: ReactNode
  indeterminate?: boolean
  onCheckedChange?: (checked: boolean) => void
  onChange?: InputHTMLAttributes<HTMLInputElement>['onChange']
  testId?: string
}

export function Checkbox({
  label,
  indeterminate = false,
  checked,
  defaultChecked,
  onCheckedChange,
  onChange,
  disabled = false,
  id,
  className,
  testId,
  ...rest
}: CheckboxProps) {
  const autoId = useId()
  const boxId = id ?? autoId
  const inputRef = useRef<HTMLInputElement>(null)

  useEffect(() => {
    if (inputRef.current) {
      inputRef.current.indeterminate = indeterminate
    }
  }, [indeterminate])

  const visual = (
    <span className="relative inline-flex h-[16px] w-[16px] shrink-0 items-center justify-center">
      <input
        ref={inputRef}
        id={boxId}
        type="checkbox"
        checked={checked}
        defaultChecked={defaultChecked}
        disabled={disabled}
        data-testid={testId}
        onChange={(e) => {
          onChange?.(e)
          onCheckedChange?.(e.currentTarget.checked)
        }}
        className="peer absolute inset-0 h-full w-full cursor-pointer opacity-0 disabled:cursor-not-allowed"
        {...rest}
      />
      <span
        aria-hidden="true"
        className={cn(
          'pointer-events-none flex h-[16px] w-[16px] items-center justify-center rounded-[5px] border transition-colors duration-150',
          '[border-color:var(--mh-border-strong)] [background:var(--mh-surface)] [color:#ffffff]',
          'peer-checked:[border-color:var(--mh-primary)] peer-checked:[background:var(--mh-primary)] peer-checked:[&_.mh-check-mark]:opacity-100',
          indeterminate && '[border-color:var(--mh-primary)] [background:var(--mh-primary)]',
          'peer-focus-visible:outline-2 peer-focus-visible:outline-offset-2 peer-focus-visible:outline-[var(--mh-primary)]',
          'peer-disabled:opacity-45',
        )}
      >
        {indeterminate ? (
          <Minus className="h-[11px] w-[11px]" strokeWidth={3} />
        ) : (
          <Check
            className="mh-check-mark h-[11px] w-[11px] opacity-0 transition-opacity"
            strokeWidth={3}
          />
        )}
      </span>
    </span>
  )

  if (!label) {
    return <span className={cn('inline-flex items-center', className)}>{visual}</span>
  }

  return (
    <label
      htmlFor={boxId}
      className={cn(
        'inline-flex items-center gap-2 select-none text-[13px] [color:var(--mh-ink)]',
        disabled ? 'cursor-not-allowed opacity-55' : 'cursor-pointer',
        className,
      )}
    >
      {visual}
      <span>{label}</span>
    </label>
  )
}
