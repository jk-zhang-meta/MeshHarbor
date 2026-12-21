// SPDX-License-Identifier: AGPL-3.0-only
/** Only the server holds credentials. This tab selects a view independently
 *  of any other tab that happens to share its HttpOnly cookies. */
export interface PlatformView {
  userId: string
  tenantId: string
  expiresAt: number
  trusted?: boolean
}

let selected: PlatformView | null = null

export function currentPlatformView(): PlatformView | null {
  return selected && selected.expiresAt * 1000 > Date.now() ? selected : null
}

// A reload may restore this entry after both identity and access are checked
// again. Never copy a selection into a newly opened window via sessionStorage.
export function platformHistoryHint(): PlatformView | null {
  const hint = window.history.state?.mhPlatformView
  return hint && typeof hint.userId === 'string' && typeof hint.tenantId === 'string' &&
    Number.isFinite(hint.expiresAt) && hint.expiresAt * 1000 > Date.now() ? hint : null
}

export function rememberPlatformView() {
  const state = window.history.state
  const view = currentPlatformView()
  if (!view && !state?.mhPlatformView) return
  try {
    window.history.replaceState({ ...state, mhPlatformView: view ? { ...view } : null }, '')
  } catch {
    // Storage restrictions only disable restoration after a reload.
  }
}

export function selectPlatformView(view: PlatformView | null) {
  selected = view
  rememberPlatformView()
}

// Rolling trusted-workspace renewals extend expiry in place so in-flight API
// requests and file-copy sessions keep their `view === currentPlatformView()`
// identity without spurious AbortErrors or remounts.
export function renewPlatformViewExpiry(expiresAt: number): boolean {
  if (!selected || selected.trusted !== true || !Number.isFinite(expiresAt) || expiresAt * 1000 <= Date.now()) {
    return false
  }
  selected.expiresAt = expiresAt
  rememberPlatformView()
  return true
}
