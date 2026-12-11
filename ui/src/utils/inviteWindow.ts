// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
/**
 * The "invited" badge on a device that is in the org through invitations.
 *
 * The server sends the window (`invite` on a device row: the union of the
 * device's live invitations — the earliest join, the latest deadline). Every
 * length is computed here, against the moment the tooltip opens, so
 * "remaining" never shows the value from when the page loaded.
 */
import i18n from '@/plugins/i18n'

/** Read at call time, so a caller re-renders in the current language. */
function t(key: string, named?: Record<string, unknown>): string {
  return named ? i18n.global.t(key, named) : i18n.global.t(key)
}

/** The wire shape (`DeviceRow.invite`). Both RFC 3339. */
export interface InviteWindow {
  joined_at: string
  access_until: string
}

export interface InviteFacts {
  joined: string
  ends: string
  total: string
  /** `Ended` once the deadline has passed. */
  remaining: string
  expired: boolean
  /** An hour or less left: the chip turns amber. */
  endingSoon: boolean
}

const HOUR_MS = 3_600_000

/** A length in whole units, the temporary-devices page's own wording:
 *  `3 d 4 h`, `5 h 12 min`, `7 min` (never `0 min` while time is left). */
export function formatSpan(ms: number): string {
  const s = Math.max(0, Math.floor(ms / 1000))
  const d = Math.floor(s / 86_400)
  const h = Math.floor((s % 86_400) / 3600)
  const m = Math.floor((s % 3600) / 60)
  if (d >= 1) return t('tempDevices.dh', { d, h })
  if (h >= 1) return t('tempDevices.hm', { h, m })
  return t('tempDevices.m', { m: Math.max(m, s > 0 ? 1 : 0) })
}

function fmtDate(ms: number): string {
  try {
    return new Date(ms).toLocaleString(String(i18n.global.locale.value))
  } catch {
    return new Date(ms).toISOString()
  }
}

/** What the tooltip says, or `null` for a window that cannot be read. */
export function inviteFacts(
  win: InviteWindow | null | undefined,
  now: number = Date.now(),
): InviteFacts | null {
  if (!win) return null
  const joined = Date.parse(win.joined_at)
  const until = Date.parse(win.access_until)
  if (Number.isNaN(joined) || Number.isNaN(until)) return null
  const left = until - now
  return {
    joined: fmtDate(joined),
    ends: fmtDate(until),
    total: formatSpan(until - joined),
    remaining: left > 0 ? formatSpan(left) : t('mh.dev.invite.ended'),
    expired: left <= 0,
    endingSoon: left > 0 && left <= HOUR_MS,
  }
}
