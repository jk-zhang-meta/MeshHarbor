// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { createPinia, setActivePinia } from 'pinia'

vi.mock('@/plugins/router', () => ({
  default: { push: vi.fn(), currentRoute: { value: { name: 'dashboard' } } },
}))

vi.mock('@/composables/useSnackbar', () => ({
  useSnackbar: () => ({ showError: vi.fn() }),
}))

import {
  api,
  EXPECTED_PRINCIPAL_HEADER,
  getClientAuthEpoch,
  setClientPrincipalResolver,
} from '@/api/client'
import { createBrowserAdapter } from '@/platform/browser'
import { useAuthStore } from '@/stores/auth'

function jsonResp(status: number, body: unknown): Response {
  return {
    ok: status >= 200 && status < 300,
    status,
    headers: {
      get: (name: string) => (name.toLowerCase() === 'content-type' ? 'application/json' : null),
    },
    json: async () => body,
    blob: async () => new Blob(),
  } as unknown as Response
}

describe('Board C #1: Clipboard cross-account 401 refresh-retry fencing', () => {
  let mockFetch: ReturnType<typeof vi.fn>
  const origFetch = globalThis.fetch

  beforeEach(() => {
    setActivePinia(createPinia())
    mockFetch = vi.fn()
    globalThis.fetch = mockFetch as unknown as typeof globalThis.fetch
  })

  afterEach(() => {
    globalThis.fetch = origFetch
    vi.restoreAllMocks()
  })

  it('cancels clipboard push retry when account switches mid-401-refresh so Account A payload is NEVER submitted under Account B', async () => {
    const auth = useAuthStore()
    auth.user = {
      id: '6760000000000000000000aa',
      email: 'alice@example.com',
      username: 'alice',
      display_name: 'Alice',
    }

    let resolveRefresh!: (resp: Response) => void
    mockFetch.mockImplementation((url: string) => {
      if (url === '/api/account/clipboard/push') {
        return Promise.resolve(jsonResp(401, { error: 'token_expired' }))
      }
      if (url === '/api/auth/refresh') {
        return new Promise<Response>((resolve) => {
          resolveRefresh = resolve
        })
      }
      return Promise.resolve(jsonResp(200, { ok: true }))
    })

    const adapter = createBrowserAdapter()
    const pushPromise = adapter.clipboard.push({
      kind: 'text',
      content_b64: btoa('alice-top-secret-clipboard'),
    })

    // Wait until initial push got 401 and entered /api/auth/refresh
    await vi.waitFor(() => {
      expect(mockFetch).toHaveBeenCalledWith('/api/auth/refresh', expect.anything())
    })

    // Verify initial push carried Account A's X-Expected-Principal-Id header!
    const firstPushCall = mockFetch.mock.calls.find(([u]) => u === '/api/account/clipboard/push')!
    const firstHeaders = (firstPushCall[1] as RequestInit).headers as Record<string, string>
    expect(firstHeaders[EXPECTED_PRINCIPAL_HEADER]).toBe('6760000000000000000000aa')

    // Mid-refresh: user switches browser session to Account B!
    auth.user = {
      id: '6760000000000000000000bb',
      email: 'bob@example.com',
      username: 'bob',
      display_name: 'Bob',
    }
    window.dispatchEvent(new CustomEvent('mh:account-cleared', { detail: { epoch: 99 } }))

    // Now /api/auth/refresh succeeds with Account B's fresh cookie!
    resolveRefresh(jsonResp(200, { ok: true }))

    const result = await pushPromise
    expect(result.ok).toBe(false)
    expect(result.error).toMatch(/Account changed|aborted/i)

    // CRITICAL INVARIANT: /api/account/clipboard/push MUST have been called ONLY ONCE
    // (the initial 401) and NEVER retried under Account B's newly refreshed token!
    const pushCalls = mockFetch.mock.calls.filter(([u]) => u === '/api/account/clipboard/push')
    expect(pushCalls).toHaveLength(1)
  })

  it('aborts api.post 401 retry when X-Expected-Principal-Id disagrees with refreshed session principal even without AbortSignal', async () => {
    let activePrincipal = '6760000000000000000000aa'
    setClientPrincipalResolver(() => activePrincipal)

    let resolveRefresh!: (resp: Response) => void
    mockFetch.mockImplementation((url: string) => {
      if (url === '/api/account/clipboard/push') {
        return Promise.resolve(jsonResp(401, { error: 'expired' }))
      }
      if (url === '/api/auth/refresh') {
        return new Promise<Response>((resolve) => {
          resolveRefresh = resolve
        })
      }
      return Promise.resolve(jsonResp(200, { ok: true }))
    })

    const reqPromise = api.post(
      '/account/clipboard/push',
      { kind: 'text', content_b64: btoa('secret-a') },
      {
        headers: { [EXPECTED_PRINCIPAL_HEADER]: '6760000000000000000000aa' },
        expectedAccountEpoch: getClientAuthEpoch(),
      },
    )

    await vi.waitFor(() => {
      expect(mockFetch).toHaveBeenCalledWith('/api/auth/refresh', expect.anything())
    })

    // Principal switched to B while refresh was in flight!
    activePrincipal = '6760000000000000000000bb'
    resolveRefresh(jsonResp(200, { user: { id: '6760000000000000000000bb' } }))

    await expect(reqPromise).rejects.toMatchObject({ name: 'AbortError' })
    const pushCalls = mockFetch.mock.calls.filter(([u]) => u === '/api/account/clipboard/push')
    expect(pushCalls).toHaveLength(1)
  })

  it('attaches X-Expected-Principal-Id and aborts in-flight file blob PUT immediately on account reset', async () => {
    const auth = useAuthStore()
    auth.user = {
      id: '6760000000000000000000aa',
      email: 'alice@example.com',
      username: 'alice',
      display_name: 'Alice',
    }

    let capturedSignal: AbortSignal | undefined
    mockFetch.mockImplementation((_url: string, init?: RequestInit) => {
      capturedSignal = init?.signal ?? undefined
      return new Promise<Response>((_resolve, reject) => {
        init?.signal?.addEventListener('abort', () => {
          reject(new DOMException('Aborted', 'AbortError'))
        })
      })
    })

    const adapter = createBrowserAdapter()
    const pushPromise = adapter.clipboard.push({
      kind: 'files',
      files: [{ name: 'keys.txt', size_bytes: 5, sha256: 'a'.repeat(64) }],
      inline_files_b64: [btoa('hello')],
    })

    await vi.waitFor(() => expect(mockFetch).toHaveBeenCalledTimes(1))
    const [, init] = mockFetch.mock.calls[0]!
    expect((init.headers as Record<string, string>)[EXPECTED_PRINCIPAL_HEADER]).toBe(
      '6760000000000000000000aa',
    )
    expect(capturedSignal?.aborted).toBe(false)

    // Switch account mid-blob-upload
    window.dispatchEvent(new CustomEvent('mh:account-cleared', { detail: { epoch: 105 } }))
    expect(capturedSignal?.aborted).toBe(true)

    const result = await pushPromise
    expect(result.ok).toBe(false)
    expect(mockFetch).toHaveBeenCalledTimes(1)
  })
})
