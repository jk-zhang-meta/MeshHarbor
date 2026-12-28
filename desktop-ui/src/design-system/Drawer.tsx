// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { useRef, type ReactNode } from 'react'
import * as DialogPrimitive from '@radix-ui/react-dialog'
import { X } from 'lucide-react'
import { cn } from '@/lib/cn'

export interface DrawerProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  title?: ReactNode
  subtitle?: ReactNode
  width?: number
  headerActions?: ReactNode
  footer?: ReactNode
  children: ReactNode
  testId?: string
  className?: string
}

export function Drawer({
  open,
  onOpenChange,
  title,
  subtitle,
  width = 420,
  headerActions,
  footer,
  children,
  testId,
  className,
}: DrawerProps) {
  // Capture the opener synchronously on false -> true transition so controlled
  // Drawers without a Radix Dialog.Trigger still restore focus on Escape (`Codex R4 F10`).
  const openerRef = useRef<HTMLElement | null>(null)
  const wasOpenRef = useRef(false)
  if (open && !wasOpenRef.current) {
    if (typeof document !== 'undefined' && document.activeElement instanceof HTMLElement) {
      openerRef.current = document.activeElement
    }
  }
  wasOpenRef.current = open

  return (
    <DialogPrimitive.Root open={open} onOpenChange={onOpenChange}>
      <DialogPrimitive.Portal>
        <DialogPrimitive.Overlay className="fixed inset-0 z-50 bg-black/25 backdrop-blur-[2px] transition-opacity duration-150" />
        <DialogPrimitive.Content
          data-testid={testId}
          aria-describedby={undefined}
          onCloseAutoFocus={(e) => {
            const target = openerRef.current
            openerRef.current = null
            if (target && target.isConnected) {
              e.preventDefault()
              target.focus()
            }
          }}
          style={{ width }}
          className={cn(
            'fixed inset-y-0 right-0 z-50 flex max-w-[92vw] flex-col',
            'border-l [border-color:var(--mh-hairline)] [background:var(--mh-canvas)] [box-shadow:var(--mh-overlay-shadow)]',
            'focus:outline-none',
            className,
          )}
        >
          <header className="flex shrink-0 items-center justify-between gap-3 border-b [border-color:var(--mh-hairline)] [background:var(--mh-topbar)] px-4 py-3.5 backdrop-blur-md">
            <div className="min-w-0">
              {title ? (
                <DialogPrimitive.Title className="truncate text-[14.5px] font-semibold tracking-[-0.01em] [color:var(--mh-ink)]">
                  {title}
                </DialogPrimitive.Title>
              ) : (
                <DialogPrimitive.Title className="sr-only">Inspector</DialogPrimitive.Title>
              )}
              {subtitle && (
                <p className="mt-0.5 truncate text-[12px] [color:var(--mh-ink-muted)]">
                  {subtitle}
                </p>
              )}
            </div>
            <div className="flex shrink-0 items-center gap-1.5">
              {headerActions}
              <DialogPrimitive.Close
                type="button"
                aria-label="Close"
                className="flex h-7 w-7 items-center justify-center rounded-full [color:var(--mh-ink-muted)] transition-colors hover:[background:var(--mh-tonal-neutral)] hover:[color:var(--mh-ink)]"
              >
                <X className="h-[15px] w-[15px]" aria-hidden="true" />
              </DialogPrimitive.Close>
            </div>
          </header>

          <div className="flex-1 overflow-y-auto p-4 mh-scroll">{children}</div>

          {footer && (
            <footer className="flex shrink-0 items-center justify-end gap-2 border-t [border-color:var(--mh-hairline)] [background:var(--mh-surface)] px-4 py-3">
              {footer}
            </footer>
          )}
        </DialogPrimitive.Content>
      </DialogPrimitive.Portal>
    </DialogPrimitive.Root>
  )
}
