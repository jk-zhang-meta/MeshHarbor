// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { ApiError } from '@/api/client'

export type TranslateFn = (key: string, params?: Record<string, unknown>) => string

function extractApiStatus(err: unknown): number | null {
  if (err instanceof ApiError) return err.status
  if (err && typeof err === 'object' && typeof (err as { status?: unknown }).status === 'number') {
    return (err as { status: number }).status
  }
  return null
}

function extractApiErrorCode(err: unknown): string {
  if (!err || typeof err !== 'object') return ''
  const data = (err as { data?: unknown }).data
  if (data && typeof data === 'object') {
    const code =
      (data as { error?: unknown; code?: unknown }).error ??
      (data as { code?: unknown }).code
    if (typeof code === 'string') return code.trim().toLowerCase()
  }
  return ''
}

function isNetworkFailure(err: unknown): boolean {
  if (!(err instanceof Error)) return false
  if (err.name === 'TypeError') return true
  const msg = err.message.toLowerCase()
  return (
    msg.includes('failed to fetch') ||
    msg.includes('networkerror') ||
    msg.includes('network request failed') ||
    msg.includes('load failed')
  )
}

/**
 * Map API / network exceptions to safe, localized UI messages so raw server
 * or runtime exception strings (which may expose internal terminology or
 * bypass localization) are never rendered directly to end users.
 */
export function localizeApiError(
  err: unknown,
  t: TranslateFn,
  fallbackKey: string,
  overrides?: {
    forbiddenKey?: string
    notFoundKey?: string
    conflictKey?: string
    badRequestKey?: string
  },
): string {
  const status = extractApiStatus(err)
  const code = extractApiErrorCode(err)

  if (code === 'not_a_member') {
    return t('mh.api.notAMember')
  }
  if (code.includes('pinned')) {
    return t('mh.mgmtDevices.pinnedReadOnlyHint')
  }
  if (status === 401) {
    return t('mh.api.unauthorized')
  }
  if (status === 403 || code === 'forbidden' || code === 'permission_denied') {
    return t(overrides?.forbiddenKey ?? 'mh.api.forbidden')
  }
  if (status === 404 || code === 'not_found') {
    return t(overrides?.notFoundKey ?? 'mh.api.notFound')
  }
  if (status === 409 || code === 'conflict' || code === 'revision_conflict') {
    return t(overrides?.conflictKey ?? 'mh.api.conflict')
  }
  if (status === 400 || status === 422 || code === 'bad_request' || code === 'invalid_input') {
    return t(overrides?.badRequestKey ?? fallbackKey)
  }
  if (status === 429 || code === 'rate_limited') {
    return t('mh.api.rateLimited')
  }
  if (status !== null && status >= 500) {
    return t('mh.api.serverError', { status })
  }
  if (isNetworkFailure(err)) {
    return t('mh.api.unreachable')
  }
  return t(fallbackKey)
}
