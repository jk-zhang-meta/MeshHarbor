// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { describe, expect, it } from 'vitest'
import { parseRouteInput, getVisibleDesktopRoutes } from '@/app/routes'
import { detectOsKind, meshLatencyTier, vpnLatencyTier, formatDisplayVersion } from '@/lib/format'
import {
  bumpAccountEpoch,
  getAccountEpoch,
  queryClient,
  reconcileAuthChangedPayload,
} from '@/platform'

describe('Desktop routes & Rust tray intent normalization', () => {
  it('hides Game Boost on macOS/Linux and hides Safe Browser on Linux', () => {
    // macOS: no Game Boost, has Safe Browser
    expect(getVisibleDesktopRoutes(false, true).some((r) => r.id === 'game-boost')).toBe(false)
    expect(getVisibleDesktopRoutes(false, true).some((r) => r.id === 'safe-browser')).toBe(true)
    // Windows: both visible
    expect(getVisibleDesktopRoutes(true, true).some((r) => r.id === 'game-boost')).toBe(true)
    expect(getVisibleDesktopRoutes(true, true).some((r) => r.id === 'safe-browser')).toBe(true)
    // Linux: neither Game Boost nor Safe Browser
    expect(getVisibleDesktopRoutes(false, false).some((r) => r.id === 'game-boost')).toBe(false)
    expect(getVisibleDesktopRoutes(false, false).some((r) => r.id === 'safe-browser')).toBe(false)
    expect(parseRouteInput('/game-boost', false, true).route).toBe('overview')
    expect(parseRouteInput('/safe-browser', false, false).route).toBe('overview')
    expect(parseRouteInput('/game-boost', true, true).route).toBe('game-boost')

    // Superadmin route is strictly gated on superadminSupported === true
    expect(getVisibleDesktopRoutes(true, true, false).some((r) => r.id === 'superadmin')).toBe(false)
    expect(getVisibleDesktopRoutes(true, true, true).some((r) => r.id === 'superadmin')).toBe(true)
    expect(parseRouteInput('/superadmin', true, true, false).route).toBe('devices')
    expect(parseRouteInput('/superadmin', true, true, true).route).toBe('superadmin')
  })

  it('maps Rust tray intents & query strings accurately', () => {
    expect(parseRouteInput('/vpn?tab=proxies', true)).toEqual({
      route: 'vpn',
      params: { tab: 'proxies' },
    })
    expect(parseRouteInput('/onboarding?focus=join', false)).toEqual({
      route: 'account',
      params: { focus: 'join' },
    })
    expect(parseRouteInput('/network', false)).toEqual({
      route: 'devices',
      params: { view: 'map' },
    })
    expect(parseRouteInput('#/devices?select=dev-1', true)).toEqual({
      route: 'devices',
      params: { select: 'dev-1' },
    })
  })
})

describe('OS detection, zero-false-red latency & account epoch isolation', () => {
  it('never misclassifies Darwin/Windows/unknown as Linux', () => {
    expect(detectOsKind('Darwin 26.2 arm64')).toBe('macos')
    expect(detectOsKind('Windows 11 Pro 24H2')).toBe('windows')
    expect(detectOsKind('Ubuntu 24.04 aarch64')).toBe('linux')
    expect(detectOsKind('')).toBe('unknown')
    expect(detectOsKind('FreeBSD')).toBe('unknown')
  })

  it('never uses red for slow-but-reachable latency', () => {
    expect(meshLatencyTier(42)).toBe('good')
    expect(meshLatencyTier(135)).toBe('mid')
    expect(meshLatencyTier(260)).toBe('warn')
    expect(meshLatencyTier(null, { failed: true })).toBe('error')

    expect(vpnLatencyTier(85)).toBe('good')
    expect(vpnLatencyTier(240)).toBe('mid')
    expect(vpnLatencyTier(480)).toBe('warn')
    expect(vpnLatencyTier(null)).toBe('error')
    expect(vpnLatencyTier(undefined)).toBe('muted')
  })

  it('formats 9.0.0 generation cleanly', () => {
    expect(formatDisplayVersion('9.0.0')).toBe('9')
    expect(formatDisplayVersion('agent-v9.0.0')).toBe('9')
  })

  it('atomically clears TanStack Query cache when account epoch bumps', () => {
    queryClient.setQueryData(['daemon', getAccountEpoch(), 'status'], { ok: true })
    expect(queryClient.getQueryCache().getAll().length).toBeGreaterThan(0)
    const prev = getAccountEpoch()
    const next = bumpAccountEpoch()
    expect(next).toBe(prev + 1)
    expect(queryClient.getQueryCache().getAll().length).toBe(0)
  })

  it('deduplicates same-account auth-changed progress events without spurious epoch bumps', () => {
    const start = getAccountEpoch()
    // First observation of epoch 100 initializes baseline without bumping
    expect(reconcileAuthChangedPayload({ auth_epoch: 100, signed_in: true })).toBe(false)
    expect(getAccountEpoch()).toBe(start)
    // Repeated same-epoch progress event does NOT bump
    expect(reconcileAuthChangedPayload({ auth_epoch: 100, signed_in: true })).toBe(false)
    expect(getAccountEpoch()).toBe(start)
    // Genuine new auth_epoch strictly advances & purges cache
    expect(reconcileAuthChangedPayload({ auth_epoch: 101, signed_in: true })).toBe(true)
    expect(getAccountEpoch()).toBe(start + 1)
  })
})
