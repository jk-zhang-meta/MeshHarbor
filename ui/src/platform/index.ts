// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { createBrowserAdapter } from './browser'
import type { BuildTarget, PlatformAdapter } from './contracts'
import { createTauriAdapter } from './tauri'

export * from './contracts'

export function currentBuildTarget(): BuildTarget {
  const raw = typeof __MH_BUILD_TARGET__ !== 'undefined' ? __MH_BUILD_TARGET__ : 'workspace-web'
  if (raw === 'desktop' || raw === 'personal-web' || raw === 'workspace-web') return raw
  return 'workspace-web'
}

export function isSuperAdminBuildEnabled(): boolean {
  if (typeof __MH_ENABLE_SUPERADMIN__ !== 'undefined') {
    return Boolean(__MH_ENABLE_SUPERADMIN__)
  }
  return currentBuildTarget() === 'workspace-web'
}

export function isTauriRuntime(): boolean {
  if (typeof window === 'undefined') return false
  const w = window as unknown as { __TAURI__?: { core?: { invoke?: unknown } } }
  return typeof w.__TAURI__?.core?.invoke === 'function'
}

export type RuntimeOsKind = 'windows' | 'macos' | 'linux' | 'unknown'

/** Detect host OS from navigator hints (UA-CH platform, navigator.platform, userAgent). */
export function detectRuntimeOs(): RuntimeOsKind {
  if (typeof navigator === 'undefined') return 'unknown'
  const nav = navigator as Navigator & { userAgentData?: { platform?: string } }
  const raw = [nav.userAgentData?.platform, nav.platform, nav.userAgent]
    .filter((v): v is string => typeof v === 'string' && v.trim().length > 0)
    .join(' ')
    .toLowerCase()
  if (!raw) return 'unknown'
  if (/\bwin(?:32|64|dows)?\b|windows nt/.test(raw)) return 'windows'
  if (/macintosh|mac os x|\bmacos\b|\bmacintel\b|\bmacarm\b|\bdarwin\b/.test(raw)) return 'macos'
  if (/\blinux\b|\bx11\b/.test(raw)) return 'linux'
  return 'unknown'
}

/**
 * Local Desktop Game Accelerator is Windows-only on Desktop (macOS & Linux hide
 * the desktop sidebar entry and redirect `/game-boost` to `/vpn`). Browser Web
 * always keeps Game Boost available so users on any OS can manage Windows PCs
 * and OpenWrt routers remotely.
 */
export function isDesktopGameBoostSupported(): boolean {
  if (!isTauriRuntime() && currentBuildTarget() !== 'desktop') {
    return true
  }
  const os = detectRuntimeOs()
  if (os === 'macos' || os === 'linux') return false
  return true
}

let cachedAdapter: PlatformAdapter | null = null

export function getPlatformAdapter(): PlatformAdapter {
  if (cachedAdapter) return cachedAdapter
  if (isTauriRuntime() || currentBuildTarget() === 'desktop') {
    try {
      if (isTauriRuntime()) {
        cachedAdapter = createTauriAdapter()
        return cachedAdapter
      }
    } catch {
      /* fallback when desktop bundle previewed in plain browser */
    }
  }
  cachedAdapter = createBrowserAdapter(currentBuildTarget())
  return cachedAdapter
}

export function setPlatformAdapterForTest(adapter: PlatformAdapter | null): void {
  cachedAdapter = adapter
}
