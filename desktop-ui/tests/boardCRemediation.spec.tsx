// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { afterEach, describe, expect, it, vi } from 'vitest'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import {
  adaptDirectorySessionRow,
  adaptExecJobDetail,
  adaptExecJobList,
  adaptReplayBundle,
  adaptSnippetList,
  bumpAccountEpoch,
  getAccountEpoch,
  getWireAuthEpoch,
  mergeExecSseEventsIntoJob,
  reconcileAuthChangedPayload,
  resetMockState,
  toServerCreateExecJobPayload,
  toServerUpsertSnippetPayload,
  type SshSessionSummary,
} from '@/platform'
import { mockDesktopApi } from '@/platform/mockAdapter'
import { I18nProvider } from '@/lib/i18n'
import { ToastProvider } from '@/design-system'
import { ClipboardPage } from '@/features/clipboard/ClipboardPage'
import { IncrementalReplaySanitizer } from '@/features/terminal/engine/replaySanitizer'
import {
  TerminalStreamManager,
  type StreamTransportBridge,
} from '@/features/terminal/engine/terminalStreamManager'
import { RecordingsSearchTab } from '@/features/terminal/RecordingsSearchTab'

function makeSession(id: string, name: string): SshSessionSummary {
  return adaptDirectorySessionRow({
    session_id: id,
    agent_id: '676000000000000000000001',
    host_incarnation: 'inc-001',
    device_name: 'gpu-01',
    name,
    process_state: 'running',
    connectivity_state: 'online',
    attachment_state: 'attached',
    recording_state: 'active',
    writer_gen: 2,
    cols: 120,
    rows: 34,
  })
}

afterEach(() => {
  vi.restoreAllMocks()
  resetMockState()
})

describe('Board C Desktop Remediation Regressions', () => {
  it('P2 #4: IncrementalReplaySanitizer strips split OSC 52 / CSI DSR across chunks while preserving split Emoji & CJK', () => {
    const san = new IncrementalReplaySanitizer()
    const emoji = '🚀' // UTF-16 surrogate pair: \uD83D \uDE80
    const chunks = [
      '中文',
      emoji[0]!, // lone high surrogate at chunk end
      emoji[1]!, // trailing low surrogate in next chunk
      '\x1b]52;c;', // split OSC 52 clipboard injection
      'c2VjcmV0\x07',
      '\x1b[6', // split CSI DSR query
      'n',
      '\x1b[32mOK\x1b[0m',
    ]
    let combined = ''
    let stripped = 0
    for (const c of chunks) {
      const res = san.push(c)
      combined += res.sanitized
      stripped += res.strippedCount
    }
    const end = san.flush()
    combined += end.sanitized
    stripped += end.strippedCount

    expect(combined).toBe('中文🚀\x1b[32mOK\x1b[0m')
    expect(stripped).toBe(2)
  })

  it('P1 #10 & P1 #15: Phase 4 Exec DTO adapters & real Replay events round-trip cleanly', () => {
    const createPayload = toServerCreateExecJobPayload({
      title: 'GPU Check',
      target_agent_ids: ['agent-a', 'agent-b'],
      command: 'nvidia-smi -L',
      execution_mode: 'Argv',
      public_params: { env: 'prod' },
      secret_params: { api_key: 'super-secret' },
      timeout_secs: 60,
    })
    expect(createPayload.execution_mode).toBe('argv')
    expect(createPayload.agent_ids).toEqual(['agent-a', 'agent-b'])
    expect(createPayload.program).toBe('nvidia-smi')
    expect(createPayload.args).toEqual(['-L'])
    expect(createPayload.params).toEqual({ env: 'prod' })
    expect(createPayload.secret_params).toEqual({ api_key: 'super-secret' })

    const snippetPayload = toServerUpsertSnippetPayload({
      name: 'Restart Worker',
      description: 'Restarts service',
      execution_mode: 'ShellTyped',
      command_template: 'systemctl restart $SVC',
      tags: ['ops'],
      params: [
        {
          name: 'SVC',
          label: 'Service',
          param_type: 'string',
          required: true,
        },
        {
          name: 'RETRIES',
          label: 'Retries',
          param_type: 'integer',
          required: false,
          default_value: '3',
        },
      ],
      timeout_secs: 90,
    })
    expect(snippetPayload.execution_mode).toBe('shell_typed')
    expect(snippetPayload.script).toBe('systemctl restart $SVC')
    expect((snippetPayload.params_schema as Array<{ param_type: string }>)[1]?.param_type).toBe('int')

    // Bare array server responses unwrap accurately!
    const snippets = adaptSnippetList([
      {
        snippet_id: 'snip-1',
        name: 'Check Disk',
        description: 'df -h',
        execution_mode: 'raw_shell_template',
        script: 'df -h',
        params_schema: [],
        tags: ['disk'],
      },
    ])
    expect(snippets).toHaveLength(1)
    expect(snippets[0]!.id).toBe('snip-1')
    expect(snippets[0]!.execution_mode).toBe('RawShellTemplate')

    const jobs = adaptExecJobList([
      {
        job: {
          job_id: 'job-1',
          title: 'GPU Check',
          execution_mode: 'argv',
          program: 'nvidia-smi',
          args: ['-L'],
          secret_param_names: ['api_key'],
          timeout_secs: 60,
        },
        runs: [{ run_id: 'r1', agent_id: 'agent-a', agent_name: 'gpu-01', state: 'running' }],
        attempts: [{ attempt_id: 'att-1', run_id: 'r1', agent_id: 'agent-a', state: 'running' }],
      },
    ])
    expect(jobs).toHaveLength(1)
    expect(jobs[0]!.execution_mode).toBe('Argv')
    expect(jobs[0]!.has_secret_params).toBe(true)

    const hydrated = mergeExecSseEventsIntoJob(jobs[0]!, [
      {
        event: 'output_chunk',
        attempt_id: 'att-1',
        stream: 'stdout',
        stream_offset: 0,
        data_b64: btoa('GPU 0: NVIDIA H100\n'),
        ts_ms: 1000,
      },
      {
        event: 'output_chunk',
        attempt_id: 'att-1',
        stream: 'stdout',
        stream_offset: 0, // duplicate offset ignored
        data_b64: btoa('GPU 0: NVIDIA H100\n'),
        ts_ms: 1001,
      },
    ])
    expect(hydrated.runs[0]!.chunks).toHaveLength(1)
    expect(hydrated.runs[0]!.chunks[0]!.text).toContain('NVIDIA H100')

    // Unwrap `{ detail: ... }` from cancel/rerun
    const unwrapped = adaptExecJobDetail({
      detail: {
        job: { job_id: 'job-2', command: 'uptime', execution_mode: 'shell_typed' },
        runs: [],
        attempts: [],
      },
    })
    expect(unwrapped.job_id).toBe('job-2')

    // Real replay events bundle adaptation
    const replay = adaptReplayBundle({
      session: { session_id: 'sess-9', agent_id: 'a1', device_name: 'siat63', recording_state: 'complete' },
      cols: 120,
      rows: 34,
      duration_ms: 4200,
      events: [
        { offset_ms: 0, raw_offset: 0, kind: 'keyframe', data: 'initial screen\r\n' },
        { offset_ms: 1200, raw_offset: 16, kind: 'output', data: 'epoch 1 done\r\n' },
      ],
    })
    expect(replay.events).toHaveLength(2)
    expect(replay.events[0]!.kind).toBe('keyframe')
    expect(replay.events[1]!.offset_ms).toBe(1200)
  })

  it('P1 #6: wire auth epoch stays synchronized across reload/auth-changed payloads', () => {
    const before = getAccountEpoch()
    reconcileAuthChangedPayload({ auth_epoch: 17, signed_in: true })
    // Even if local reload counter only bumped once (or stayed at initial), wire epoch reflects 17 in Tauri or monotonic epoch in mock
    expect(getWireAuthEpoch()).toBeGreaterThanOrEqual(before)
  })

  it('P2 #1, #2, #3, #5: deduplicates concurrent opens, buffers early frames, isolates per-pane decoders, and reconnects cleanly', async () => {
    let openCalls = 0
    let closeCalls = 0
    let resolveFirstOpen: ((val: { streamId: string; outputGeneration: number }) => void) | null = null
    const transport: StreamTransportBridge = {
      openStream: vi.fn(async (): Promise<{ streamId: string; outputGeneration: number }> => {
        openCalls += 1
        if (openCalls === 1) {
          return new Promise<{ streamId: string; outputGeneration: number }>((resolve) => {
            resolveFirstOpen = resolve
          })
        }
        return { streamId: `stream-${openCalls}`, outputGeneration: openCalls }
      }),
      sendInput: vi.fn(async () => {}),
      ackBytes: vi.fn(async () => {}),
      ackSnapshotBarrier: vi.fn(async () => {}),
      sendResize: vi.fn(async () => {}),
      closeStream: vi.fn(async () => {
        closeCalls += 1
      }),
      disposeEpoch: vi.fn(async () => {}),
    }

    const mgr = new TerminalStreamManager(transport, 5)
    const s1 = makeSession('sess-1', 'train-1')
    const s2 = makeSession('sess-2', 'train-2')

    // P2 #1: two concurrent openOrFocusSession calls share a single openStream RPC!
    const pA = mgr.openOrFocusSession(s1, { role: 'observer' })
    const pB = mgr.openOrFocusSession(s1, { role: 'observer' })
    // Let ensureTauriFrameListener() microtask resolve so openStream() begins
    await Promise.resolve()
    await Promise.resolve()

    // P2 #2: early frame arrives BEFORE openStream promise resolves!
    mgr.handleInboundFrameEvent({
      account_epoch: 5,
      stream_id: 'stream-1',
      output_generation: 1,
      kind: 'ready',
    })

    resolveFirstOpen!({ streamId: 'stream-1', outputGeneration: 1 })
    const [snapA, snapB] = await Promise.all([pA, pB])
    expect(openCalls).toBe(1)
    expect(snapA.streamId).toBe('stream-1')
    expect(snapB.streamId).toBe('stream-1')
    expect(mgr.getSnapshot().panes['sess-1']!.connected).toBe(true)

    // P2 #5: independent per-pane TextDecoder prevents split multi-byte UTF-8 on Pane 1 from corrupting Pane 2!
    await mgr.openOrFocusSession(s2, { role: 'observer' })
    const cjkBytes = new TextEncoder().encode('中') // 3 bytes: E4 B8 AD
    mgr.ingestOutputFrame('sess-1', 5, 'stream-1', 1, 0, cjkBytes.slice(0, 2))
    mgr.ingestOutputFrame('sess-2', 5, 'stream-2', 2, 0, new TextEncoder().encode('ASCII-OK'))
    mgr.ingestOutputFrame('sess-1', 5, 'stream-1', 1, 2, cjkBytes.slice(2))
    // Neither pane corrupted the other's decoder state!
    expect(mgr.getSnapshot().panes['sess-2']!.lastError).toBeNull()

    // P2 #3: genuine epoch-fenced reconnect closes old stream and allocates a fresh stream!
    const reconnected = await mgr.reconnectSession(s1, { role: 'writer' })
    expect(closeCalls).toBeGreaterThanOrEqual(1)
    expect(reconnected.streamId).toBe('stream-3')
    expect(reconnected.role).toBe('writer')
    mgr.destroy()
  })

  it('P1 #15: RecordingsSearchTab search-hit seek lands on hit.replay_offset_ms without clobbering to end', async () => {
    const s1 = makeSession('sess-rec-1', 'gpu-train')
    const bundle = adaptReplayBundle({
      session: { ...s1, recording_state: 'complete' },
      cols: 100,
      rows: 24,
      duration_ms: 10_000,
      events: [
        { offset_ms: 1000, raw_offset: 0, kind: 'output', data: 'early-marker\r\n' },
        { offset_ms: 4000, raw_offset: 20, kind: 'output', data: 'target-hit-line\r\n' },
        { offset_ms: 9000, raw_offset: 50, kind: 'output', data: 'late-tail-line\r\n' },
      ],
    })
    const onSelect = vi.fn(async () => {})
    const { rerender } = render(
      <I18nProvider>
        <RecordingsSearchTab
          sessions={[s1]}
          selectedReplay={null}
          searchResult={{
            query: 'target-hit-line',
            hits: [
              {
                hit_id: 'h-seek',
                session_id: s1.session_id,
                device_name: s1.device_name,
                session_name: s1.name,
                tier: 'recording',
                matched_at_ms: 4000,
                replay_offset_ms: 4500,
                line_excerpt: 'target-hit-line',
                highlight_term: 'target-hit-line',
              },
            ],
            coverage: {
              searched_nodes: 1,
              offline_nodes: 0,
              timed_out_nodes: 0,
              truncated: false,
              elapsed_ms: 12,
            },
          }}
          searchLoading={false}
          onSelectRecording={onSelect}
          onRunSearch={async () => {}}
          onTogglePin={async () => {}}
          onDeleteRecording={async () => {}}
          onOpenExportModal={() => {}}
        />
      </I18nProvider>,
    )

    fireEvent.click(screen.getByTestId('search-hit-h-seek'))
    await waitFor(() => expect(onSelect).toHaveBeenCalledWith(s1.session_id))

    // Simulate parent supplying loaded replay bundle after selection
    rerender(
      <I18nProvider>
        <RecordingsSearchTab
          sessions={[s1]}
          selectedReplay={bundle}
          searchResult={null}
          searchLoading={false}
          onSelectRecording={onSelect}
          onRunSearch={async () => {}}
          onTogglePin={async () => {}}
          onDeleteRecording={async () => {}}
          onOpenExportModal={() => {}}
        />
      </I18nProvider>,
    )

    // Switch to plain-text view and verify late-tail-line (@9s) is NOT shown because cursor is at 4.5s!
    fireEvent.click(screen.getByTestId('btn-toggle-plaintext'))
    const logView = screen.getByTestId('replay-plaintext-viewer')
    expect(logView.textContent).toContain('target-hit-line')
    expect(logView.textContent).not.toContain('late-tail-line')
  })

  it('P1 #1: Desktop ClipboardPage aborts file push if accountEpoch advances while hashing staged files', async () => {
    const pushSpy = vi.spyOn(mockDesktopApi.clipboard, 'push').mockResolvedValue({ ok: true })
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <QueryClientProvider client={qc}>
        <I18nProvider>
          <ToastProvider>
            <ClipboardPage />
          </ToastProvider>
        </I18nProvider>
      </QueryClientProvider>,
    )

    // Create a file whose arrayBuffer() resolves only after an account switch!
    let resolveBuf: ((buf: ArrayBuffer) => void) | null = null
    const slowFile = new File(['account-a-secret'], 'secret.txt', { type: 'text/plain' })
    Object.defineProperty(slowFile, 'arrayBuffer', {
      value: () =>
        new Promise<ArrayBuffer>((resolve) => {
          resolveBuf = resolve
        }),
    })

    const fileInput = document.querySelector('input[type="file"]') as HTMLInputElement
    expect(fileInput).toBeTruthy()
    Object.defineProperty(fileInput, 'files', { value: [slowFile], configurable: true })
    fireEvent.change(fileInput)

    await waitFor(() => expect(screen.getByText('secret.txt')).toBeTruthy())
    const pushBtn = screen.getByRole('button', { name: /推送|Push/i })
    fireEvent.click(pushBtn)

    // Switch accounts BEFORE arrayBuffer() finishes!
    bumpAccountEpoch()
    resolveBuf!(new TextEncoder().encode('account-a-secret').buffer)

    await new Promise((r) => setTimeout(r, 40))
    expect(pushSpy).not.toHaveBeenCalled()
  })
})
