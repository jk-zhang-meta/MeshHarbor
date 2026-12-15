// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
// Shared display formatters for the stats surfaces.
//
// `null` is deliberately distinct from `0` throughout: a class whose bytes
// were never measured must render an em dash, not a confident zero. The
// server signals this with `bytes_known`, and these helpers keep the
// distinction visible rather than coercing it away.
import i18n from '@/plugins/i18n'

export function formatBytes(v: number | null | undefined): string {
  if (v === null || v === undefined || !Number.isFinite(v)) return '—'
  if (v >= 1_073_741_824) return `${(v / 1_073_741_824).toFixed(1)} GiB`
  if (v >= 1_048_576) return `${(v / 1_048_576).toFixed(1)} MiB`
  if (v >= 1024) return `${(v / 1024).toFixed(1)} KiB`
  return `${Math.round(v)} B`
}

/** Minutes → `2h 15m` / `45m` / `38s` (localized), so short sessions stay legible. */
export function formatMinutes(v: number | null | undefined): string {
  if (v === null || v === undefined || !Number.isFinite(v)) return '—'
  if (v <= 0) return i18n.global.t('mh.stats.fmt.m', { m: 0 })
  if (v < 1) return i18n.global.t('mh.stats.fmt.s', { s: Math.round(v * 60) })
  const h = Math.floor(v / 60)
  const m = Math.round(v % 60)
  return h > 0
    ? i18n.global.t('mh.stats.fmt.hm', { h, m })
    : i18n.global.t('mh.stats.fmt.m', { m })
}

/** Seconds → the same shape as `formatMinutes`. */
export function formatDuration(secs: number | null | undefined): string {
  if (secs === null || secs === undefined || !Number.isFinite(secs)) return '—'
  return formatMinutes(secs / 60)
}

/**
 * Format generation-style MeshHarbor versions (`7.0.0` → `7`, `7.1.0` → `7.1`,
 * `agent-v7.0.0` → `7`, `v7.0.0` → `7`) while preserving legacy `0.x.y`
 * strings (`0.7.2` → `0.7.2`) untouched.
 */
export function formatDisplayVersion(raw: string | null | undefined): string {
  const s = (raw ?? '').trim().replace(/^(?:agent-)?v/i, '')
  if (!s) return ''
  if (/^[1-9]\d*\.0\.0$/.test(s)) return s.slice(0, s.indexOf('.'))
  if (/^[1-9]\d*\.[1-9]\d*\.0$/.test(s)) return s.slice(0, s.lastIndexOf('.'))
  return s
}
