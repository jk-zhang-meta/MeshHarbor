// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { describe, expect, it, vi, beforeEach, afterEach } from 'vitest'
import { createPinia, setActivePinia } from 'pinia'
import { createBrowserAdapter } from '@/platform/browser'
import { api } from '@/api/client'

describe('Board C Web Clipboard & Adapter Remediation Regressions', () => {
  const origFetch = globalThis.fetch

  beforeEach(() => {
    setActivePinia(createPinia())
  })

  afterEach(() => {
    vi.restoreAllMocks()
    globalThis.fetch = origFetch
  })

  it('P1 #1: browser clipboard push aborts before /account/clipboard/push when mh:account-cleared fires mid-blob-upload', async () => {
    let resolvePut: ((resp: Response) => void) | null = null
    const fetchMock = vi.fn(
      () =>
        new Promise<Response>((resolve) => {
          resolvePut = resolve
        }),
    )
    globalThis.fetch = fetchMock as unknown as typeof fetch
    const postSpy = vi.spyOn(api, 'post').mockResolvedValue({ ok: true })

    const adapter = createBrowserAdapter()
    const pushPromise = adapter.clipboard.push({
      kind: 'files',
      files: [{ name: 'secret.pdf', size_bytes: 5, sha256: 'abc', mime: 'application/pdf' }],
      inline_files_b64: [btoa('hello')],
      expected_account_epoch: 1,
    })

    // Wait for blob PUT fetch to begin
    await Promise.resolve()
    await Promise.resolve()
    expect(fetchMock).toHaveBeenCalledTimes(1)

    // Switch accounts BEFORE blob PUT resolves!
    window.dispatchEvent(new CustomEvent('mh:account-cleared', { detail: { epoch: 2 } }))
    resolvePut!(new Response(null, { status: 200 }))

    const result = await pushPromise
    expect(result.ok).toBe(false)
    expect(result.error?.toLowerCase()).toContain('account changed')
    expect(postSpy).not.toHaveBeenCalled()
  })
})
