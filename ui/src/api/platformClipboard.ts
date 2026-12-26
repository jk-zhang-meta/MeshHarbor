// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
/**
 * Super-Admin Global Clipboard Management API (PersonalWeb :57006 / `workspace-web` ONLY).
 *
 * Physically excluded from `desktop` builds via `vite.config.ts` (`DESKTOP_EXCLUDED_PATTERNS`).
 * Ordinary personal accounts remain strictly isolated to their own devices via
 * `/api/local/clipboard/*` and `/api/account/clipboard/*`.
 */
import { api } from './client'

export interface PlatformClipboardItem {
  id: string
  user_id: string
  owner_email?: string | null
  owner_name?: string | null
  source_device_id: string
  source_device_name: string
  kind: 'text' | 'image_png'
  preview: string
  size_bytes: number
  sha256: string
  created_at_ms: number
}

export interface PlatformClipboardHistoryResponse {
  items: PlatformClipboardItem[]
}

export interface PlatformClipboardPushRequest {
  target_user_id?: string | null
  target_device_id?: string | null
  kind: 'text' | 'image_png'
  content_b64: string
}

export const platformClipboardApi = {
  async listHistory(userId?: string | null): Promise<PlatformClipboardHistoryResponse> {
    const query = userId ? `?user_id=${encodeURIComponent(userId)}` : ''
    return api.get<PlatformClipboardHistoryResponse>(`/platform/clipboard/history${query}`)
  },
  async push(req: PlatformClipboardPushRequest): Promise<{ ok: boolean; delivered_devices?: number }> {
    return api.post('/platform/clipboard/push', req)
  },
  async clearUserHistory(userId: string): Promise<{ ok: boolean; cleared?: number }> {
    return api.delete(`/platform/clipboard/history/${encodeURIComponent(userId)}`)
  },
}
