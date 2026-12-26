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
