// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { useRef, type ReactNode } from 'react'
import * as DialogPrimitive from '@radix-ui/react-dialog'
import { X } from 'lucide-react'
import { cn } from '@/lib/cn'

export interface DialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  title: ReactNode
  description?: ReactNode
  maxWidth?: number
  footer?: ReactNode
  children?: ReactNode
  hideCloseButton?: boolean
  testId?: string
  className?: string
}

export function Dialog({
  open,
  onOpenChange,
  title,
  description,
  maxWidth = 540,
  footer,
  children,
  hideCloseButton = false,
  testId,
  className,
}: DialogProps) {
  // Capture the opener synchronously on false -> true transition so controlled
  // Dialogs without a Radix Dialog.Trigger still restore focus on Escape (`Codex R4 F10`).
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
        <DialogPrimitive.Overlay className="fixed inset-0 z-50 bg-black/35 backdrop-blur-[3px] transition-opacity duration-150" />
        <DialogPrimitive.Content
          data-testid={testId}
          aria-describedby={description ? undefined : undefined}
          onCloseAutoFocus={(e) => {
            const target = openerRef.current
            openerRef.current = null
            if (target && target.isConnected) {
              e.preventDefault()
              target.focus()
            }
          }}
          style={{ maxWidth }}
          className={cn(
            'fixed left-1/2 top-1/2 z-50 flex max-h-[88vh] w-[calc(100vw-2rem)] -translate-x-1/2 -translate-y-1/2 flex-col overflow-hidden',
            'rounded-[16px] border [border-color:var(--mh-border-strong)] [background:var(--mh-surface)] [box-shadow:var(--mh-overlay-shadow)]',
            'focus:outline-none',
            className,
          )}
        >
          <header className="flex shrink-0 items-start justify-between gap-3 border-b [border-color:var(--mh-hairline)] px-5 py-4">
            <div className="min-w-0">
              <DialogPrimitive.Title className="text-[15.5px] font-semibold leading-snug tracking-[-0.015em] [color:var(--mh-ink)]">
                {title}
              </DialogPrimitive.Title>
              {description ? (
                <DialogPrimitive.Description className="mt-1 text-[12.5px] leading-relaxed [color:var(--mh-ink-muted)]">
                  {description}
                </DialogPrimitive.Description>
              ) : (
                <DialogPrimitive.Description className="sr-only">
                  Dialog content
                </DialogPrimitive.Description>
              )}
            </div>
            {!hideCloseButton && (
              <DialogPrimitive.Close
                type="button"
                aria-label="Close"
                className="-mr-1 -mt-0.5 flex h-7 w-7 shrink-0 items-center justify-center rounded-full [color:var(--mh-ink-muted)] transition-colors hover:[background:var(--mh-tonal-neutral)] hover:[color:var(--mh-ink)]"
              >
                <X className="h-[15px] w-[15px]" aria-hidden="true" />
              </DialogPrimitive.Close>
            )}
          </header>

          {children !== undefined && children !== null && (
            <div className="flex-1 overflow-y-auto px-5 py-4 mh-scroll">{children}</div>
          )}

          {footer && (
            <footer className="flex shrink-0 items-center justify-end gap-2 border-t [border-color:var(--mh-hairline)] [background:var(--mh-surface-subtle)] px-5 py-3">
              {footer}
            </footer>
          )}
        </DialogPrimitive.Content>
      </DialogPrimitive.Portal>
    </DialogPrimitive.Root>
  )
}
