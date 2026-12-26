// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { afterEach, describe, expect, it, vi } from 'vitest'
import { createTauriAdapter } from '@/platform/tauri'

/**
 * Route-B Desktop Security Invariant:
 * Desktop uses domain-typed Tauri IPC commands (zero popup `cmd_open_account`,
 * zero generic HTTP passthrough, zero JWT/refresh token returned to WebView JS).
 */
describe('desktop Route-B account & native viewer IPC never exposes credentials', () => {
  afterEach(() => {
    delete (globalThis as Record<string, unknown>).__TAURI__
  })

  it('queries local account state via domain-typed cmd_account_state without tokens', async () => {
    const invoke = vi.fn(async (cmd: string) => {
      if (cmd === 'cmd_account_state') {
        return {
          mode: 'signed_in',
          email: 'alice@example.com',
          server_url: 'https://mesh.example.com',
          auth_epoch: 3,
        }
      }
      return {}
    })
    ;(globalThis as Record<string, unknown>).__TAURI__ = { core: { invoke } }

    const adapter = createTauriAdapter()
    const state = await adapter.localDaemon.getAccountState()
    expect(invoke).toHaveBeenCalledWith('cmd_account_state', {})
    expect(state.mode).toBe('signed_in')
    expect(state.email).toBe('alice@example.com')
    expect(state).not.toHaveProperty('token')
    expect(state).not.toHaveProperty('access_token')
    expect(state).not.toHaveProperty('refresh_token')
  })

  it('launches sibling native viewer via cmd_launch_native_viewer without passing JWTs from JS', async () => {
    const invoke = vi.fn(async (_cmd: string, _args?: Record<string, unknown>) => ({
      session_key: '111111111111111111111111:222222222222222222222222',
    }))
    ;(globalThis as Record<string, unknown>).__TAURI__ = { core: { invoke } }

    const adapter = createTauriAdapter()
    const res = await adapter.remoteDesktop.launchNativeViewer({
      tenant_id: '111111111111111111111111',
      agent_id: '222222222222222222222222',
      agent_name: 'Workstation',
      audio_enabled: false,
    })
    expect(res.mode).toBe('native')
    expect(invoke).toHaveBeenCalledWith(
      'cmd_launch_native_viewer',
      expect.objectContaining({
        req: expect.objectContaining({ agent_name: 'Workstation' }),
      }),
    )
    expect(invoke.mock.calls[0]?.[1]).not.toHaveProperty('ws_token')
  })
})
