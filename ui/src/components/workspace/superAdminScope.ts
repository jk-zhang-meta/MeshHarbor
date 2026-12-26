// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
/**
 * Super-Admin discriminated account scope model (`workspace-web` ONLY;
 * physically excluded from `desktop` bundles via `components/workspace/` pattern).
 *
 * Prevents sentinel strings like `'__guest__'` from ever being passed as a literal
 * `user_id` parameter to backend APIs.
 */

export type AccountScope =
  | { kind: 'all' }
  | { kind: 'guest_only' }
  | { kind: 'account'; userId: string }

export const GUEST_SCOPE_QUERY_VALUE = '__guest__'

export function accountScopeFromRaw(raw: unknown): AccountScope {
  if (typeof raw !== 'string') return { kind: 'all' }
  const trimmed = raw.trim()
  if (!trimmed) return { kind: 'all' }
  if (trimmed === GUEST_SCOPE_QUERY_VALUE || trimmed === 'guest_only') {
    return { kind: 'guest_only' }
  }
  return { kind: 'account', userId: trimmed }
}

export function accountScopeToSelectValue(scope: AccountScope): string | null {
  if (scope.kind === 'guest_only') return GUEST_SCOPE_QUERY_VALUE
  if (scope.kind === 'account') return scope.userId
  return null
}

/** Returns a real account `user_id` ONLY when `scope.kind === 'account'`; NEVER returns a sentinel. */
export function accountScopeToApiUserId(scope: AccountScope): string | null {
  return scope.kind === 'account' ? scope.userId : null
}

export function isGuestDeviceRecord(rec: {
  owner_user_id?: string | null
  user_id?: string | null
  guest_enrollment?: boolean | null
  is_guest?: boolean | null
  ephemeral?: boolean | null
  is_temporary?: boolean | null
}): boolean {
  const ownerId = rec.owner_user_id || rec.user_id || ''
  return Boolean(
    rec.guest_enrollment || rec.is_guest || rec.ephemeral || rec.is_temporary || !ownerId,
  )
}

/**
 * Authoritative account-scope matcher shared across `SuperAdminScopeBar`,
 * `DevicesView`, `VpnDevicePanelsTab`, `PlatformClipboardAdminPanel`, and
 * all Super-Admin views:
 * - `'all'` matches every device.
 * - `'guest_only'` matches strictly guest/ephemeral/ownerless devices.
 * - `'account'` matches strictly non-guest devices explicitly owned by `scope.userId`
 *   (NEVER ownerless devices, and NEVER guest devices whose `owner_user_id` is the admin!).
 */
export function matchesAccountScope(
  rec: {
    owner_user_id?: string | null
    user_id?: string | null
    guest_enrollment?: boolean | null
    is_guest?: boolean | null
    ephemeral?: boolean | null
    is_temporary?: boolean | null
  },
  scope: AccountScope,
): boolean {
  if (scope.kind === 'all') return true
  const isGuest = isGuestDeviceRecord(rec)
  if (scope.kind === 'guest_only') return isGuest
  if (isGuest) return false
  const ownerId = (rec.owner_user_id || rec.user_id || '').trim()
  return Boolean(ownerId && ownerId === scope.userId)
}
