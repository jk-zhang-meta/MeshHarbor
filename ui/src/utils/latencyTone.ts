// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD

export type SemanticLatencyTier = 'good' | 'mid' | 'warn' | 'error' | 'muted'

/**
 * Apple HIG zero-false-red semantic latency scale for mesh peer / game RTT:
 * - `< 80 ms`  -> `'good'`  (Apple green)
 * - `80–179 ms` -> `'mid'`  (Calm blue — healthy cross-region link)
 * - `>= 180 ms` -> `'warn'` (Warm amber — far but reachable; NEVER red!)
 * - Actual failure / timeout (`failed === true` or `ms <= 0`) -> `'error'` (Red)
 * - Untested / offline (`null` / `undefined` without failure) -> `'muted'` (Neutral gray)
 */
export function meshLatencyTier(
  ms: number | null | undefined,
  opts?: { failed?: boolean; stalled?: boolean },
): SemanticLatencyTier {
  if (opts?.stalled) return 'warn'
  if (ms === null || ms === undefined || !Number.isFinite(ms)) {
    return opts?.failed ? 'error' : 'muted'
  }
  if (ms <= 0) return 'error'
  if (ms < 80) return 'good'
  if (ms < 180) return 'mid'
  return 'warn'
}

/**
 * Apple HIG zero-false-red semantic latency scale for VPN proxy / website probe RTT:
 * - `< 150 ms`   -> `'good'`  (Apple green)
 * - `150–349 ms` -> `'mid'`   (Calm blue — healthy cross-region proxy)
 * - `>= 350 ms`  -> `'warn'`  (Warm amber — far but reachable; NEVER red!)
 * - Actual failure / timeout (`ms === null` or `ms <= 0`) -> `'error'` (Red)
 * - Untested (`undefined`) -> `'muted'` (Neutral gray)
 */
export function vpnLatencyTier(ms: number | null | undefined): SemanticLatencyTier {
  if (ms === undefined) return 'muted'
  if (ms === null || !Number.isFinite(ms) || ms <= 0) return 'error'
  if (ms < 150) return 'good'
  if (ms < 350) return 'mid'
  return 'warn'
}
