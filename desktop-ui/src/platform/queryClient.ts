// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
/**
 * TanStack Query v5 synchronization engine for MeshHarbor 9.0.0 Desktop UI.
 *
 * - Desktop-tuned SWR defaults (`staleTime: 4_000`, `gcTime: 5 min`, `retry: 1`,
 *   `refetchOnWindowFocus: false`).
 * - Account-epoch scoped `queryKeys` factory so sign-out / account transitions
 *   atomically isolate every cached query across all 12 screens.
 * - `useDocumentVisible()` hook so background / tray-hidden polling automatically
 *   drops to zero (`refetchInterval: visible ? ms : false`).
 */
import { useSyncExternalStore } from 'react'
import { QueryClient } from '@tanstack/react-query'
import type { DesktopDevicesScope, GpuRange } from './types'

export function createDesktopQueryClient(): QueryClient {
  return new QueryClient({
    defaultOptions: {
      queries: {
        staleTime: 4_000,
        gcTime: 5 * 60_000,
        retry: 1,
        refetchOnWindowFocus: false,
        refetchOnReconnect: false,
      },
      mutations: {
        retry: 0,
      },
    },
  })
}

export const queryClient: QueryClient = createDesktopQueryClient()

export const queryKeys = {
  daemon: {
    all: (epoch: number) => ['daemon', epoch] as const,
    status: (epoch: number) => ['daemon', epoch, 'status'] as const,
    accountState: (epoch: number) => ['daemon', epoch, 'accountState'] as const,
    deviceView: (epoch: number) => ['daemon', epoch, 'deviceView'] as const,
    devices: (epoch: number, page = 1, perPage = 100, scope?: DesktopDevicesScope) =>
      scope
        ? (['daemon', epoch, 'devices', page, perPage, scope] as const)
        : (['daemon', epoch, 'devices', page, perPage] as const),
    devicesPage: (epoch: number, page = 1, perPage = 100, scope?: DesktopDevicesScope) =>
      ['daemon', epoch, 'devices', 'page', page, perPage, scope ?? 'default'] as const,
    mesh: (epoch: number) => ['daemon', epoch, 'mesh'] as const,
    updateStatus: (epoch: number) => ['daemon', epoch, 'updateStatus'] as const,
    pendingConsents: (epoch: number) => ['daemon', epoch, 'pendingConsents'] as const,
    invitations: (epoch: number) => ['daemon', epoch, 'invitations'] as const,
    autostart: (epoch: number) => ['daemon', epoch, 'autostart'] as const,
    filesDir: (epoch: number) => ['daemon', epoch, 'filesDir'] as const,
    permissions: (epoch: number) => ['daemon', epoch, 'permissions'] as const,
    configEntries: (epoch: number) => ['daemon', epoch, 'configEntries'] as const,
    defaultServer: (epoch: number) => ['daemon', epoch, 'defaultServer'] as const,
    defaultDeviceName: (epoch: number) => ['daemon', epoch, 'defaultDeviceName'] as const,
    uiLanguage: (epoch: number) => ['daemon', epoch, 'uiLanguage'] as const,
  },
  vpn: {
    all: (epoch: number) => ['vpn', epoch] as const,
    snapshot: (epoch: number) => ['vpn', epoch, 'snapshot'] as const,
    connections: (epoch: number) => ['vpn', epoch, 'connections'] as const,
    logs: (epoch: number, level = 'all') => ['vpn', epoch, 'logs', level] as const,
    subscriptions: (epoch: number) => ['vpn', epoch, 'subscriptions'] as const,
    templates: (epoch: number) => ['vpn', epoch, 'templates'] as const,
    ipInfo: (epoch: number) => ['vpn', epoch, 'ipInfo'] as const,
    appRules: (epoch: number) => ['vpn', epoch, 'appRules'] as const,
    profileDoc: (epoch: number, profileId: string) =>
      ['vpn', epoch, 'profileDoc', profileId] as const,
  },
  gameBoost: {
    all: (epoch: number) => ['gameBoost', epoch] as const,
    config: (epoch: number) => ['gameBoost', epoch, 'config'] as const,
    localGames: (epoch: number) => ['gameBoost', epoch, 'localGames'] as const,
  },
  safeBrowser: {
    all: (epoch: number) => ['safeBrowser', epoch] as const,
    capabilities: (epoch: number) => ['safeBrowser', epoch, 'capabilities'] as const,
    exits: (epoch: number) => ['safeBrowser', epoch, 'exits'] as const,
    profiles: (epoch: number) => ['safeBrowser', epoch, 'profiles'] as const,
    status: (epoch: number, profileId?: string) =>
      ['safeBrowser', epoch, 'status', profileId ?? 'all'] as const,
  },
  forwards: {
    all: (epoch: number) => ['forwards', epoch] as const,
    list: (epoch: number) => ['forwards', epoch, 'list'] as const,
  },
  quickDrop: {
    all: (epoch: number) => ['quickDrop', epoch] as const,
    config: (epoch: number) => ['quickDrop', epoch, 'config'] as const,
    accountSettings: (epoch: number) => ['quickDrop', epoch, 'accountSettings'] as const,
    status: (epoch: number, transferId: string) =>
      ['quickDrop', epoch, 'status', transferId] as const,
  },
  clipboard: {
    all: (epoch: number) => ['clipboard', epoch] as const,
    config: (epoch: number) => ['clipboard', epoch, 'config'] as const,
    history: (epoch: number) => ['clipboard', epoch, 'history'] as const,
  },
  gpu: {
    all: (epoch: number) => ['gpu', epoch] as const,
    fleet: (epoch: number) => ['gpu', epoch, 'fleet'] as const,
    users: (epoch: number, range: GpuRange) => ['gpu', epoch, 'users', range] as const,
  },
  sharing: {
    all: (epoch: number) => ['sharing', epoch] as const,
    received: (epoch: number) => ['sharing', epoch, 'received'] as const,
    sent: (epoch: number) => ['sharing', epoch, 'sent'] as const,
    owned: (epoch: number) => ['sharing', epoch, 'owned'] as const,
  },
  alerts: {
    all: (epoch: number) => ['alerts', epoch] as const,
    rules: (epoch: number, tenantId: string) => ['alerts', epoch, 'rules', tenantId] as const,
    events: (epoch: number, tenantId: string) => ['alerts', epoch, 'events', tenantId] as const,
  },
  terminal: {
    all: (epoch: number) => ['terminal', epoch] as const,
    sessions: (epoch: number) => ['terminal', epoch, 'sessions'] as const,
    sessionDetail: (epoch: number, sessionId: string) =>
      ['terminal', epoch, 'session', sessionId] as const,
    usage: (epoch: number) => ['terminal', epoch, 'usage'] as const,
    nativeApps: (epoch: number) => ['terminal', epoch, 'nativeApps'] as const,
    execJobs: (epoch: number) => ['terminal', epoch, 'execJobs'] as const,
    snippets: (epoch: number) => ['terminal', epoch, 'snippets'] as const,
    replay: (epoch: number, sessionId: string) =>
      ['terminal', epoch, 'replay', sessionId] as const,
  },
} as const

function subscribeDocumentVisibility(callback: () => void): () => void {
  if (typeof document === 'undefined') return () => {}
  document.addEventListener('visibilitychange', callback)
  return () => {
    document.removeEventListener('visibilitychange', callback)
  }
}

function getDocumentVisibleSnapshot(): boolean {
  if (typeof document === 'undefined') return true
  return document.visibilityState !== 'hidden'
}

function getDocumentVisibleServerSnapshot(): boolean {
  return true
}

/**
 * Reactive document visibility state for tray-aware polling (`refetchInterval: visible ? ms : false`).
 */
export function useDocumentVisible(): boolean {
  return useSyncExternalStore(
    subscribeDocumentVisibility,
    getDocumentVisibleSnapshot,
    getDocumentVisibleServerSnapshot,
  )
}
