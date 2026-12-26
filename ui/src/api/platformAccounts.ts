// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { api } from '@/api/client'

export type PlatformAccountApprovalState =
  | 'pending'
  | 'approved'
  | 'rejected'
  | 'suspended'
  | 'legacy_unreviewed'

export interface PlatformAccountVpnSummary {
  has_subscription: boolean
  suspended: boolean
  effective_status?: 'active' | 'suspended' | 'expired' | 'quota_exceeded' | 'unconfigured' | string
  group_ids: string[]
  traffic_used_bytes: number
  traffic_quota_bytes?: number | null
  speed_limit_mbps?: number | null
  device_limit?: number | null
  expires_at_ms?: number | null
}

export interface PlatformAccountItem {
  user_id: string
  email: string
  username: string
  display_name: string
  email_verified: boolean
  approval_state: PlatformAccountApprovalState
  approval_revision: number
  is_platform_admin: boolean
  can_manage?: boolean
  personal_tenant_id?: string | null
  device_count: number
  online_device_count: number
  vpn_subscription?: PlatformAccountVpnSummary | null
  created_at: string
}

export interface PlatformAccountCounts {
  all: number
  pending: number
  approved: number
  suspended: number
  rejected: number
}

export interface PlatformAccountListResponse {
  items: PlatformAccountItem[]
  total: number
  counts: PlatformAccountCounts
}

export interface CreatePlatformAccountRequest {
  email: string
  display_name?: string
  username?: string
  password: string
}

export const platformAccountsApi = {
  list(params?: { q?: string; status?: string }): Promise<PlatformAccountListResponse> {
    const qs = new URLSearchParams()
    if (params?.q?.trim()) qs.set('q', params.q.trim())
    if (params?.status && params.status !== 'all') qs.set('status', params.status)
    const suffix = qs.toString() ? `?${qs.toString()}` : ''
    return api.get<PlatformAccountListResponse>(`/platform/accounts${suffix}`)
  },

  create(body: CreatePlatformAccountRequest): Promise<PlatformAccountItem> {
    return api.post<PlatformAccountItem>('/platform/accounts', body)
  },

  review(
    userId: string,
    state: 'approved' | 'rejected' | 'suspended',
    expectedRevision?: number,
  ): Promise<PlatformAccountItem> {
    return api.post<PlatformAccountItem>(
      `/platform/accounts/${encodeURIComponent(userId)}/review`,
      {
        state,
        ...(typeof expectedRevision === 'number' ? { expected_revision: expectedRevision } : {}),
      },
    )
  },

  resetPassword(
    userId: string,
    newPassword: string,
  ): Promise<{ ok: boolean; user_id: string; approval_revision?: number | null }> {
    return api.post<{ ok: boolean; user_id: string; approval_revision?: number | null }>(
      `/platform/accounts/${encodeURIComponent(userId)}/reset-password`,
      { new_password: newPassword },
    )
  },

  resendActivation(userId: string): Promise<{ ok: boolean; user_id: string; email: string }> {
    return api.post<{ ok: boolean; user_id: string; email: string }>(
      `/platform/accounts/${encodeURIComponent(userId)}/resend-activation`,
      {},
    )
  },

  deleteAccount(userId: string): Promise<void> {
    return api.delete<void>(`/platform/accounts/${encodeURIComponent(userId)}`)
  },
}
