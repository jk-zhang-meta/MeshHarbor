// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { Laptop, Smartphone, Terminal } from 'lucide-react'
import { cn } from '@/lib/cn'

export type OsKind = 'macos' | 'windows' | 'android' | 'ios' | 'linux' | 'unknown'

export function normalizeOsKind(raw?: string | null): OsKind {
  const s = (raw ?? '').trim().toLowerCase()
  if (!s) return 'unknown'
  if (s.includes('ios') || s.includes('iphone') || s.includes('ipad')) return 'ios'
  if (s.includes('mac') || s.includes('darwin') || s.includes('osx')) return 'macos'
  if (s.includes('win')) return 'windows'
  if (s.includes('android')) return 'android'
  if (
    s.includes('linux') ||
    s.includes('ubuntu') ||
    s.includes('debian') ||
    s.includes('fedora') ||
    s.includes('arch') ||
    s.includes('alpine') ||
    s.includes('centos') ||
    s.includes('openwrt')
  ) {
    return 'linux'
  }
  return 'unknown'
}

export interface OsIconProps {
  os?: OsKind | string | null
  size?: number
  className?: string
  title?: string
}

export function OsIcon({ os, size = 16, className, title }: OsIconProps) {
  const kind = normalizeOsKind(os)
  const cls = cn('shrink-0', className)

  switch (kind) {
    case 'macos':
      return (
        <svg
          width={size}
          height={size}
          viewBox="0 0 24 24"
          fill="currentColor"
          className={cls}
          aria-hidden={!title}
          role={title ? 'img' : undefined}
        >
          {title && <title>{title}</title>}
          <path d="M16.365 1.43c0 1.14-.493 2.27-1.177 3.08-.744.9-1.99 1.57-2.987 1.57-.12 0-.23-.02-.3-.03-.01-.06-.04-.22-.04-.39 0-1.15.572-2.27 1.206-2.98.804-.94 2.142-1.64 3.248-1.68.03.13.05.28.05.43zm4.565 15.71c-.03.07-.463 1.58-1.518 3.12-.945 1.34-1.94 2.71-3.43 2.71-1.517 0-1.9-.88-3.63-.88-1.698 0-2.302.91-3.67.91-1.377 0-2.332-1.26-3.428-2.8-1.287-1.82-2.323-4.63-2.323-7.28 0-4.28 2.797-6.55 5.552-6.55 1.448 0 2.675.95 3.6.95.865 0 2.222-1.01 3.902-1.01.613 0 2.886.06 4.374 2.19-.13.09-2.383 1.37-2.383 4.19 0 3.26 2.854 4.42 2.955 4.45z" />
        </svg>
      )
    case 'windows':
      return (
        <svg
          width={size}
          height={size}
          viewBox="0 0 24 24"
          fill="currentColor"
          className={cls}
          aria-hidden={!title}
          role={title ? 'img' : undefined}
        >
          {title && <title>{title}</title>}
          <rect x="3" y="3" width="8.2" height="8.2" rx="1.2" />
          <rect x="12.8" y="3" width="8.2" height="8.2" rx="1.2" />
          <rect x="3" y="12.8" width="8.2" height="8.2" rx="1.2" />
          <rect x="12.8" y="12.8" width="8.2" height="8.2" rx="1.2" />
        </svg>
      )
    case 'android':
      return (
        <svg
          width={size}
          height={size}
          viewBox="0 0 24 24"
          fill="currentColor"
          className={cls}
          aria-hidden={!title}
          role={title ? 'img' : undefined}
        >
          {title && <title>{title}</title>}
          <path d="M17.6 9.48l1.84-3.18a.5.5 0 0 0-.18-.68.5.5 0 0 0-.68.18l-1.87 3.24a11.4 11.4 0 0 0-9.42 0L5.42 5.8a.5.5 0 0 0-.68-.18.5.5 0 0 0-.18.68L6.4 9.48A10.7 10.7 0 0 0 1 18.5h22a10.7 10.7 0 0 0-5.4-9.02zM7.5 15a1.1 1.1 0 1 1 0-2.2 1.1 1.1 0 0 1 0 2.2zm9 0a1.1 1.1 0 1 1 0-2.2 1.1 1.1 0 0 1 0 2.2z" />
        </svg>
      )
    case 'ios':
      return <Smartphone size={size} className={cls} aria-hidden={!title} />
    case 'linux':
      return <Terminal size={size} className={cls} aria-hidden={!title} />
    case 'unknown':
    default:
      // Neutral Laptop icon — never render a Linux penguin for unknown OS.
      return <Laptop size={size} className={cls} aria-hidden={!title} />
  }
}
