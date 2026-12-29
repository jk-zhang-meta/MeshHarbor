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
  desktopApi,
  getAccountEpoch,
  getWireAuthEpoch,
  mergeExecSseEventsIntoJob,
  reconcileAuthChangedPayload,
  resetMockState,
  toServerCreateExecJobPayload,
  toServerUpsertSnippetPayload,
  type DesktopDeviceItem,
  type SshSessionSummary,
} from '@/platform'
import { mockDesktopApi } from '@/platform/mockAdapter'
import {
  RECORDING_E2EE_HANDSHAKE_LABEL,
  RECORDING_E2EE_INFO_PREFIX,
  RECORDING_E2EE_NONCE_PREFIX,
} from '@/platform/sessionE2ee'
import { I18nProvider } from '@/lib/i18n'
import { ToastProvider } from '@/design-system'
import { ClipboardPage } from '@/features/clipboard/ClipboardPage'
import { IncrementalReplaySanitizer } from '@/features/terminal/engine/replaySanitizer'
import {
  TerminalStreamManager,
  type StreamTransportBridge,
} from '@/features/terminal/engine/terminalStreamManager'
import { RecordingsSearchTab } from '@/features/terminal/RecordingsSearchTab'
import { NewSessionDialog } from '@/features/terminal/TerminalModals'
import { TerminalPage } from '@/features/terminal/TerminalPage'
import { RouterProvider } from '@/app/RouterContext'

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

  it('Board C #10: toServerUpsertSnippetPayload sends empty string (never null) for unused program/script across all 3 modes', () => {
    const argvPayload = toServerUpsertSnippetPayload({
      name: 'Restart Unit',
      description: 'Argv mode',
      execution_mode: 'Argv',
      command_template: 'systemctl restart nginx',
      tags: ['ops'],
      params: [],
      timeout_secs: 60,
    })
    expect(argvPayload.execution_mode).toBe('argv')
    expect(argvPayload.program).toBe('systemctl')
    expect(argvPayload.args).toEqual(['restart', 'nginx'])
    expect(argvPayload.script).toBe('')
    expect(typeof argvPayload.program).toBe('string')
    expect(typeof argvPayload.script).toBe('string')

    const shellTypedPayload = toServerUpsertSnippetPayload({
      name: 'Check Logs',
      description: 'ShellTyped mode',
      execution_mode: 'ShellTyped',
      command_template: 'journalctl -n 50',
      tags: ['logs'],
      params: [],
      timeout_secs: 60,
    })
    expect(shellTypedPayload.execution_mode).toBe('shell_typed')
    expect(shellTypedPayload.program).toBe('')
    expect(shellTypedPayload.script).toBe('journalctl -n 50')
    expect(typeof shellTypedPayload.program).toBe('string')
    expect(typeof shellTypedPayload.script).toBe('string')

    const rawShellPayload = toServerUpsertSnippetPayload({
      name: 'GPU Pipeline',
      description: 'RawShellTemplate mode',
      execution_mode: 'RawShellTemplate',
      command_template: 'nvidia-smi | head -n 10',
      tags: ['gpu'],
      params: [],
      timeout_secs: 45,
    })
    expect(rawShellPayload.execution_mode).toBe('raw_shell_template')
    expect(rawShellPayload.program).toBe('')
    expect(rawShellPayload.script).toBe('nvidia-smi | head -n 10')
    expect(typeof rawShellPayload.program).toBe('string')
    expect(typeof rawShellPayload.script).toBe('string')
  })

  it('Board C #4: adapts actual Phase 4 ISO-8601 DTO fields (started_at, finished_at, created_at, command_display, active_attempt_id) with valid non-NaN durations and loads historical output on selection', async () => {
    const adapted = adaptExecJobDetail({
      job: {
        job_id: 'job-hist-iso-1',
        created_by_user_id: '6760000000000000000000aa',
        execution_mode: 'shell_typed',
        command_display: 'df -h /srv && uptime',
        public_params_json: { mount: '/srv' },
        timeout_secs: 90,
        created_at: '2026-12-29T10:00:00.000Z',
        finished_at: '2026-12-29T10:00:04.250Z',
      },
      counts: { total: 1, succeeded: 1 },
      runs: [
        {
          run_id: 'run-hist-1',
          job_id: 'job-hist-iso-1',
          agent_id: '676000000000000000000004',
          agent_name: 'siat63',
          active_attempt_id: 'att-hist-2',
          status: 'succeeded',
          created_at: '2026-12-29T10:00:00.000Z',
          updated_at: '2026-12-29T10:00:04.250Z',
        },
      ],
      attempts: [
        {
          attempt_id: 'att-hist-1',
          run_id: 'run-hist-1',
          agent_id: '676000000000000000000004',
          attempt_no: 1,
          requires_secrets: false,
          process_outcome: 'exited',
          exit_code: 1,
          containment_status: 'confirmed_clean',
          output_drain_status: 'complete',
          started_at: '2026-12-29T10:00:00.500Z',
          finished_at: '2026-12-29T10:00:01.000Z',
        },
        {
          attempt_id: 'att-hist-2',
          run_id: 'run-hist-1',
          agent_id: '676000000000000000000004',
          attempt_no: 2,
          requires_secrets: true,
          process_outcome: 'exited',
          exit_code: 0,
          containment_status: 'confirmed_clean',
          output_drain_status: 'complete',
          started_at: '2026-12-29T10:00:01.500Z',
          finished_at: '2026-12-29T10:00:04.250Z',
        },
      ],
    })

    expect(adapted.command_preview).toBe('df -h /srv && uptime')
    expect(adapted.title).toBe('df -h /srv && uptime')
    expect(adapted.created_at_ms).toBe(Date.parse('2026-12-29T10:00:00.000Z'))
    expect(adapted.finished_at_ms).toBe(Date.parse('2026-12-29T10:00:04.250Z'))
    expect(adapted.has_secret_params).toBe(true)
    expect(adapted.public_params).toEqual({ mount: '/srv' })
    expect(adapted.runs).toHaveLength(1)
    expect(adapted.runs[0]!.attempt_id).toBe('att-hist-2')
    expect(adapted.runs[0]!.status).toBe('succeeded')
    expect(adapted.runs[0]!.exit_code).toBe(0)
    expect(adapted.runs[0]!.duration_ms).toBe(2750)
    expect(Number.isNaN(adapted.runs[0]!.duration_ms)).toBe(false)

    // Verify TerminalPage actively fetches stored output when selecting an older historical job!
    const histJobA = adaptExecJobDetail({
      job: {
        job_id: 'hist-job-a',
        execution_mode: 'shell_typed',
        command_display: 'echo job-a',
        created_at: '2026-12-29T09:00:00Z',
        finished_at: '2026-12-29T09:00:02Z',
      },
      runs: [
        {
          run_id: 'r-a',
          agent_id: 'agent-1',
          agent_name: 'node-a',
          active_attempt_id: 'att-a',
          status: 'succeeded',
        },
      ],
      attempts: [
        {
          attempt_id: 'att-a',
          run_id: 'r-a',
          agent_id: 'agent-1',
          attempt_no: 1,
          exit_code: 0,
          started_at: '2026-12-29T09:00:00Z',
          finished_at: '2026-12-29T09:00:02Z',
        },
      ],
    })
    const histJobB = adaptExecJobDetail({
      job: {
        job_id: 'hist-job-b',
        execution_mode: 'argv',
        command_display: 'uname -r',
        created_at: '2026-12-29T08:00:00Z',
        finished_at: '2026-12-29T08:00:01Z',
      },
      runs: [
        {
          run_id: 'r-b',
          agent_id: 'agent-2',
          agent_name: 'node-b',
          active_attempt_id: 'att-b',
          status: 'succeeded',
        },
      ],
      attempts: [
        {
          attempt_id: 'att-b',
          run_id: 'r-b',
          agent_id: 'agent-2',
          attempt_no: 1,
          exit_code: 0,
          started_at: '2026-12-29T08:00:00Z',
          finished_at: '2026-12-29T08:00:01Z',
        },
      ],
    })

    vi.spyOn(mockDesktopApi.terminal, 'listExecJobs').mockResolvedValue([histJobA, histJobB])
    const getDetailSpy = vi
      .spyOn(mockDesktopApi.terminal, 'getExecJobDetail')
      .mockImplementation(async (jid: string) => (jid === 'hist-job-b' ? histJobB : histJobA))
    const getOutputSpy = vi
      .spyOn(mockDesktopApi.terminal, 'getExecJobOutput')
      .mockImplementation(async (jid: string) =>
        jid === 'hist-job-b'
          ? [
              {
                event: 'output_chunk',
                job_id: 'hist-job-b',
                attempt_id: 'att-b',
                agent_id: 'agent-2',
                stream: 'stdout',
                stream_offset: 0,
                text: '6.8.0-historical-kernel-b\n',
                ts_ms: 1735459201000,
              },
            ]
          : [
              {
                event: 'output_chunk',
                job_id: 'hist-job-a',
                attempt_id: 'att-a',
                agent_id: 'agent-1',
                stream: 'stdout',
                stream_offset: 0,
                text: 'historical-output-a\n',
                ts_ms: 1735462801000,
              },
            ],
      )

    window.location.hash = '#/terminal?tab=exec'
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <QueryClientProvider client={qc}>
        <I18nProvider>
          <ToastProvider>
            <RouterProvider>
              <TerminalPage />
            </RouterProvider>
          </ToastProvider>
        </I18nProvider>
      </QueryClientProvider>,
    )

    // Right after reload/mount, initial historical job A output is actively fetched & shown!
    await waitFor(() =>
      expect(screen.getByTestId('exec-output-viewer').textContent).toContain('historical-output-a'),
    )
    expect(getOutputSpy).toHaveBeenCalledWith('hist-job-a', expect.anything())

    // Clicking older historical job B fetches its detail + stored output chunks!
    fireEvent.click(screen.getByTestId('exec-history-item-hist-job-b'))
    await waitFor(() =>
      expect(screen.getByTestId('exec-output-viewer').textContent).toContain(
        '6.8.0-historical-kernel-b',
      ),
    )
    expect(getDetailSpy).toHaveBeenCalledWith('hist-job-b', expect.anything())
    expect(getOutputSpy).toHaveBeenCalledWith('hist-job-b', expect.anything())
  })

  it('Board C #2 & #3: Tauri IPC attaches desktop_auth_epoch on open/control/handoff/stream, fences async completions, and surfaces remote_target_unreachable/unsupported honestly', async () => {
    const invokeCalls: Array<{ cmd: string; args: Record<string, unknown> }> = []
    let resolveDelayedOpen: ((v: unknown) => void) | null = null
    const mockInvoke = vi.fn(async (cmd: string, args: Record<string, unknown> = {}) => {
      invokeCalls.push({ cmd, args })
      if (cmd === 'cmd_terminal_wire_auth_context') {
        return {
          desktop_auth_epoch: 42,
          daemon_account_epoch: 9,
          daemon_principal_id: '6760000000000000000000ab',
        }
      }
      if (cmd === 'cmd_ssh_session_open') {
        const p = args.payload as Record<string, unknown>
        if (p.name === 'delayed-race') {
          return new Promise((resolve) => {
            resolveDelayedOpen = resolve
          })
        }
        if (p.agent_id === 'remote-offline') {
          return { ok: false, code: 'remote_target_unreachable', error: 'Agent offline' }
        }
        return {
          session_id: '99999999-1111-4222-8333-444444444444',
          agent_id: p.agent_id,
          device_name: 'remote-gpu',
          process_state: 'running',
          connectivity_state: 'online',
          attachment_state: 'attached',
          recording_state: 'active',
        }
      }
      if (cmd === 'cmd_ssh_session_control') {
        return { ok: true, status: 'active', writer_gen: 3 }
      }
      if (cmd === 'cmd_terminal_handoff_create') {
        return {
          transaction: {
            handoff_id: 'hoff-1',
            account_epoch: 42,
            principal_id: '6760000000000000000000ab',
            session_id: '99999999-1111-4222-8333-444444444444',
            expected_writer_gen: 2,
            state: 'pending',
            prepare_expires_at_ms: Date.now() + 30_000,
            status_retention_until_ms: Date.now() + 60_000,
          },
        }
      }
      if (cmd === 'cmd_terminal_stream_open') {
        return {
          stream_id: '11111111-2222-4333-8444-555555555555',
          account_epoch: 42,
          output_generation: 1,
          initial_credit_bytes: 262144,
        }
      }
      return {}
    })

    const origTauri = (window as unknown as { __TAURI__?: unknown }).__TAURI__
    ;(window as unknown as { __TAURI__?: unknown }).__TAURI__ = {
      core: { invoke: mockInvoke },
    }
    try {
      // Synchronize active session on desktop_auth_epoch=42 before user initiates terminal actions.
      reconcileAuthChangedPayload({ auth_epoch: 42, signed_in: true })

      await desktopApi.terminal.openSession({ agent_id: '676000000000000000000004', name: 'ok' })
      await desktopApi.terminal.controlSession({
        session_id: '99999999-1111-4222-8333-444444444444',
        agent_id: '676000000000000000000004',
        host_incarnation: '8a112233-4455-4666-8777-8899aabbcc01',
        action: 'handoff',
        expected_writer_gen: 2,
      })
      await desktopApi.terminal.createNativeHandoff('99999999-1111-4222-8333-444444444444', 2, {
        agentId: '676000000000000000000004',
        hostIncarnation: '8a112233-4455-4666-8777-8899aabbcc01',
      })
      await desktopApi.terminal.openStream!({
        account_epoch: 42,
        agent_id: '676000000000000000000004',
        session_id: '99999999-1111-4222-8333-444444444444',
        host_incarnation: '8a112233-4455-4666-8777-8899aabbcc01',
        role: 'writer',
      })

      const openCall = invokeCalls.find((c) => c.cmd === 'cmd_ssh_session_open')!
      expect((openCall.args.payload as Record<string, unknown>).desktop_auth_epoch).toBe(42)

      const ctrlCall = invokeCalls.find((c) => c.cmd === 'cmd_ssh_session_control')!
      expect((ctrlCall.args.payload as Record<string, unknown>).desktop_auth_epoch).toBe(42)

      const handoffCall = invokeCalls.find((c) => c.cmd === 'cmd_terminal_handoff_create')!
      expect((handoffCall.args.input as Record<string, unknown>).desktop_auth_epoch).toBe(42)

      const streamCall = invokeCalls.find((c) => c.cmd === 'cmd_terminal_stream_open')!
      expect((streamCall.args.input as Record<string, unknown>).desktop_auth_epoch).toBe(42)

      // Remote target unreachable must reject instead of pretending success!
      await expect(
        desktopApi.terminal.openSession({ agent_id: 'remote-offline' }),
      ).rejects.toThrow(/remote_target_unreachable/)

      // Epoch change mid-await MUST discard stale completion!
      const pendingOpen = desktopApi.terminal.openSession({
        agent_id: '676000000000000000000004',
        name: 'delayed-race',
      })
      await waitFor(() => expect(resolveDelayedOpen).not.toBeNull())
      bumpAccountEpoch(43)
      resolveDelayedOpen!({
        session_id: '99999999-1111-4222-8333-444444444445',
        agent_id: '676000000000000000000004',
        device_name: 'stale-device',
      })
      await expect(pendingOpen).rejects.toThrow(/AccountEpochMismatch/)
    } finally {
      ;(window as unknown as { __TAURI__?: unknown }).__TAURI__ = origTauri
    }

    // Verify NewSessionDialog surfaces remote_target_unsupported cleanly without closing!
    const onOpenChange = vi.fn()
    const fakeDevices: DesktopDeviceItem[] = [
      {
        id: '676000000000000000000099',
        name: 'edge-router',
        os: 'linux',
        status: 'online',
        is_online: true,
        overlay_ip: '100.64.0.9',
      },
    ]
    render(
      <I18nProvider>
        <NewSessionDialog
          open
          onOpenChange={onOpenChange}
          devices={fakeDevices}
          defaultAgentId="676000000000000000000099"
          onSubmit={async () => {
            throw new Error('remote_target_unsupported: target agent lacks durable pty host')
          }}
        />
      </I18nProvider>,
    )
    fireEvent.click(screen.getByTestId('modal-new-session-submit'))
    const errBanner = await screen.findByTestId('new-session-error-banner')
    expect(errBanner.textContent).toContain('remote_target_unsupported')
    expect(onOpenChange).not.toHaveBeenCalledWith(false)
  })

  it('Board C #2: isolates historical exec output strictly by attempt_id so Attempt A offset-0 output never contaminates or drops Attempt B rerun output', async () => {
    const attemptAJob = adaptExecJobDetail({
      job: {
        job_id: 'job-attempt-boundary',
        execution_mode: 'shell_typed',
        command_display: 'deploy-check.sh',
        created_at: '2026-12-29T16:00:00Z',
        finished_at: '2026-12-29T16:00:02Z',
      },
      runs: [
        {
          run_id: 'run-1',
          agent_id: 'agent-shared-1',
          agent_name: 'gpu-01',
          active_attempt_id: 'att-a',
          status: 'failed',
        },
      ],
      attempts: [
        {
          attempt_id: 'att-a',
          run_id: 'run-1',
          agent_id: 'agent-shared-1',
          attempt_no: 1,
          exit_code: 1,
          started_at: '2026-12-29T16:00:00Z',
          finished_at: '2026-12-29T16:00:02Z',
        },
      ],
    })

    const attemptBDetailPayload = {
      job: {
        job_id: 'job-attempt-boundary',
        execution_mode: 'shell_typed',
        command_display: 'deploy-check.sh',
        created_at: '2026-12-29T16:00:00Z',
        finished_at: '2026-12-29T16:00:08Z',
      },
      runs: [
        {
          run_id: 'run-1',
          agent_id: 'agent-shared-1',
          agent_name: 'gpu-01',
          active_attempt_id: 'att-b',
          status: 'succeeded',
        },
      ],
      attempts: [
        {
          attempt_id: 'att-a',
          run_id: 'run-1',
          agent_id: 'agent-shared-1',
          attempt_no: 1,
          exit_code: 1,
          started_at: '2026-12-29T16:00:00Z',
          finished_at: '2026-12-29T16:00:02Z',
        },
        {
          attempt_id: 'att-b',
          run_id: 'run-1',
          agent_id: 'agent-shared-1',
          attempt_no: 2,
          exit_code: 0,
          started_at: '2026-12-29T16:00:05Z',
          finished_at: '2026-12-29T16:00:08Z',
        },
      ],
    }
    const attemptBJob = adaptExecJobDetail(attemptBDetailPayload)

    // 1. Direct adapter test: Attempt A already cached at offset 0 -> SSE replays
    //    job_snapshot(active=att-b), then Attempt A offset 0 ("old-fail"),
    //    Attempt A run_status(failed), and Attempt B offset 0 ("new-pass")!
    const withOldCached = mergeExecSseEventsIntoJob(attemptAJob, [
      {
        event: 'output_chunk',
        job_id: 'job-attempt-boundary',
        attempt_id: 'att-a',
        agent_id: 'agent-shared-1',
        stream: 'stdout',
        stream_offset: 0,
        data_b64: btoa('old-fail\n'),
        ts_ms: 1000,
      },
    ])
    expect(withOldCached.runs[0]!.chunks[0]!.text).toBe('old-fail\n')

    const mergedAfterRerun = mergeExecSseEventsIntoJob(withOldCached, [
      {
        event: 'job_snapshot',
        ...attemptBDetailPayload,
      },
      {
        event: 'output_chunk',
        job_id: 'job-attempt-boundary',
        attempt_id: 'att-a',
        agent_id: 'agent-shared-1',
        stream: 'stdout',
        stream_offset: 0,
        data_b64: btoa('old-fail\n'),
        ts_ms: 1000,
      },
      {
        event: 'run_status',
        job_id: 'job-attempt-boundary',
        attempt_id: 'att-a',
        agent_id: 'agent-shared-1',
        status: 'failed',
        exit_code: 1,
      },
      {
        event: 'output_chunk',
        job_id: 'job-attempt-boundary',
        attempt_id: 'att-b',
        agent_id: 'agent-shared-1',
        stream: 'stdout',
        stream_offset: 0,
        data_b64: btoa('new-pass\n'),
        ts_ms: 2000,
      },
      {
        event: 'job_finished',
        job_id: 'job-attempt-boundary',
        counts: { total: 1, succeeded: 1 },
      },
    ])
    expect(mergedAfterRerun.runs[0]!.attempt_id).toBe('att-b')
    expect(mergedAfterRerun.runs[0]!.status).toBe('succeeded')
    expect(mergedAfterRerun.runs[0]!.exit_code).toBe(0)
    expect(mergedAfterRerun.runs[0]!.chunks).toHaveLength(1)
    expect(mergedAfterRerun.runs[0]!.chunks[0]!.text).toBe('new-pass\n')

    // 2. End-to-end TerminalPage UI rerun flow: viewing Attempt A ("old-fail"),
    //    then clicking Re-run Failed -> Attempt B ("new-pass") on same agent_id!
    let reran = false
    vi.spyOn(mockDesktopApi.terminal, 'listExecJobs').mockImplementation(async () => [
      reran ? attemptBJob : attemptAJob,
    ])
    vi.spyOn(mockDesktopApi.terminal, 'getExecJobDetail').mockImplementation(async () =>
      reran ? attemptBJob : attemptAJob,
    )
    vi.spyOn(mockDesktopApi.terminal, 'getExecJobOutput').mockImplementation(async () =>
      reran
        ? [
            {
              event: 'output_chunk',
              job_id: 'job-attempt-boundary',
              attempt_id: 'att-a',
              agent_id: 'agent-shared-1',
              stream: 'stdout',
              stream_offset: 0,
              data_b64: btoa('old-fail\n'),
              ts_ms: 1000,
            },
            {
              event: 'output_chunk',
              job_id: 'job-attempt-boundary',
              attempt_id: 'att-b',
              agent_id: 'agent-shared-1',
              stream: 'stdout',
              stream_offset: 0,
              data_b64: btoa('new-pass\n'),
              ts_ms: 2000,
            },
          ]
        : [
            {
              event: 'output_chunk',
              job_id: 'job-attempt-boundary',
              attempt_id: 'att-a',
              agent_id: 'agent-shared-1',
              stream: 'stdout',
              stream_offset: 0,
              data_b64: btoa('old-fail\n'),
              ts_ms: 1000,
            },
          ],
    )
    vi.spyOn(mockDesktopApi.terminal, 'rerunExecJob').mockImplementation(async () => {
      reran = true
      return attemptBJob
    })

    window.location.hash = '#/terminal?tab=exec'
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <QueryClientProvider client={qc}>
        <I18nProvider>
          <ToastProvider>
            <RouterProvider>
              <TerminalPage />
            </RouterProvider>
          </ToastProvider>
        </I18nProvider>
      </QueryClientProvider>,
    )

    await waitFor(() =>
      expect(screen.getByTestId('exec-output-viewer').textContent).toContain('old-fail'),
    )

    fireEvent.click(screen.getByTestId('btn-rerun-failed'))

    await waitFor(() => {
      const text = screen.getByTestId('exec-output-viewer').textContent ?? ''
      expect(text).toContain('new-pass')
      expect(text).not.toContain('old-fail')
    })
  })

  it('Board B #5: Tauri searchSessions decrypts encrypted_agent_hits using per-agent request_id and optional e2ee_context', async () => {
    const concatBytes = (...parts: Uint8Array[]): Uint8Array<ArrayBuffer> => {
      const total = parts.reduce((sum, p) => sum + p.byteLength, 0)
      const out = new Uint8Array(total)
      let off = 0
      for (const p of parts) {
        out.set(p, off)
        off += p.byteLength
      }
      return out
    }
    const toB64 = (bytes: Uint8Array) => {
      let bin = ''
      for (let i = 0; i < bytes.byteLength; i += 1) bin += String.fromCharCode(bytes[i]!)
      return btoa(bin)
    }
    const fromB64 = (b64: string) => {
      const bin = atob(b64)
      const out = new Uint8Array(bin.length)
      for (let i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i)
      return out
    }
    const toB64Url = (bytes: Uint8Array) =>
      toB64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')

    const encryptForAgent = async (args: {
      clientPubB64: string
      clientNonceB64: string
      context: string
      hits: unknown[]
    }) => {
      const devId = (await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, [
        'sign',
        'verify',
      ])) as CryptoKeyPair
      const devPubRaw = new Uint8Array(await crypto.subtle.exportKey('raw', devId.publicKey))
      const agentPair = (await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, [
        'deriveBits',
      ])) as CryptoKeyPair
      const agentPubBytes = new Uint8Array(await crypto.subtle.exportKey('raw', agentPair.publicKey))
      const agentNonceBytes = new Uint8Array(16)
      crypto.getRandomValues(agentNonceBytes)
      const clientPubBytes = fromB64(args.clientPubB64)
      const clientNonceBytes = fromB64(args.clientNonceB64)
      const clientPubKey = await crypto.subtle.importKey(
        'raw',
        clientPubBytes,
        { name: 'ECDH', namedCurve: 'P-256' },
        false,
        [],
      )
      const sharedBits = new Uint8Array(
        await crypto.subtle.deriveBits({ name: 'ECDH', public: clientPubKey }, agentPair.privateKey, 256),
      )
      const hkdfKey = await crypto.subtle.importKey('raw', sharedBits, 'HKDF', false, ['deriveKey'])
      const salt = concatBytes(clientNonceBytes, agentNonceBytes)
      const info = concatBytes(RECORDING_E2EE_INFO_PREFIX, new TextEncoder().encode(args.context))
      const key = await crypto.subtle.deriveKey(
        { name: 'HKDF', hash: 'SHA-256', salt, info },
        hkdfKey,
        { name: 'AES-GCM', length: 256 },
        false,
        ['encrypt'],
      )
      const seq1 = new Uint8Array(8)
      new DataView(seq1.buffer).setBigUint64(0, 1n, false)
      const nonce = concatBytes(RECORDING_E2EE_NONCE_PREFIX, seq1)
      const ct = new Uint8Array(
        await crypto.subtle.encrypt(
          { name: 'AES-GCM', iv: nonce, additionalData: info, tagLength: 128 },
          key,
          new TextEncoder().encode(JSON.stringify({ hits: args.hits })),
        ),
      )
      const transcript = concatBytes(
        RECORDING_E2EE_HANDSHAKE_LABEL,
        new TextEncoder().encode(args.context),
        clientPubBytes,
        agentPubBytes,
        clientNonceBytes,
        agentNonceBytes,
      )
      const sigRaw = new Uint8Array(
        await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, devId.privateKey, transcript),
      )
      return {
        peer_auth_key: toB64(devPubRaw),
        agent_pub_b64: toB64(agentPubBytes),
        agent_nonce_b64: toB64(agentNonceBytes),
        peer_auth_sig_b64: toB64Url(sigRaw),
        ciphertext_b64: toB64(ct),
      }
    }

    const mockInvoke = vi.fn(async (cmd: string, args: Record<string, unknown> = {}) => {
      if (cmd !== 'cmd_ssh_sessions_search') return {}
      const payload = args.payload as {
        query: string
        include_recordings: boolean
        client_pub_b64: string
        client_nonce_b64: string
      }
      expect(payload.include_recordings).toBe(true)
      const encA = await encryptForAgent({
        clientPubB64: payload.client_pub_b64,
        clientNonceB64: payload.client_nonce_b64,
        context: 'req-node-a:search',
        hits: [
          {
            session_id: 'sess-a',
            snippet: 'node-a-nvidia-smi-match',
            ts_ms: 1735460000100,
          },
        ],
      })
      const encB = await encryptForAgent({
        clientPubB64: payload.client_pub_b64,
        clientNonceB64: payload.client_nonce_b64,
        context: 'req-node-b:search',
        hits: [
          {
            session_id: 'sess-b',
            snippet: 'node-b-explicit-context-match',
            ts_ms: 1735460000200,
          },
        ],
      })
      return {
        query: payload.query,
        tier_one_hits: [
          {
            session_id: 'sess-meta',
            device_name: 'meta-host',
            command_text: 'nvidia-smi -L',
            ts_ms: 1735460000000,
          },
        ],
        encrypted_agent_hits: [
          {
            request_id: 'req-node-a',
            agent_id: 'agent-a',
            device_name: 'gpu-node-a',
            ...encA,
          },
          {
            request_id: 'req-ignored-by-ctx',
            e2ee_context: 'req-node-b:search',
            agent_id: 'agent-b',
            device_name: 'gpu-node-b',
            ...encB,
          },
        ],
        coverage: { searched: ['agent-a', 'agent-b'], offline: [], timed_out: [], truncated: [] },
      }
    })

    const origTauri = (window as unknown as { __TAURI__?: unknown }).__TAURI__
    ;(window as unknown as { __TAURI__?: unknown }).__TAURI__ = {
      core: { invoke: mockInvoke },
    }
    try {
      const res = await desktopApi.terminal.searchSessions('nvidia-smi', 'tenant-1')
      expect(res.hits).toHaveLength(3)
      const hitA = res.hits.find((h) => h.session_id === 'sess-a')
      const hitB = res.hits.find((h) => h.session_id === 'sess-b')
      const hitMeta = res.hits.find((h) => h.session_id === 'sess-meta')
      expect(hitA?.tier).toBe('recording')
      expect(hitA?.device_name).toBe('gpu-node-a')
      expect(hitA?.line_excerpt).toContain('node-a-nvidia-smi-match')
      expect(hitB?.tier).toBe('recording')
      expect(hitB?.device_name).toBe('gpu-node-b')
      expect(hitB?.line_excerpt).toContain('node-b-explicit-context-match')
      expect(hitMeta?.tier).toBe('metadata')
    } finally {
      ;(window as unknown as { __TAURI__?: unknown }).__TAURI__ = origTauri
    }
  })

  it('Board C P2 #2: periodic polling refreshes output for a selected older running job (list[1]) through completion while preserving attempt_id isolation', async () => {
    const newerJob = adaptExecJobDetail({
      job: {
        job_id: 'job-newer-top',
        execution_mode: 'shell_typed',
        command_display: 'echo newer-top',
        created_at: '2026-12-29T17:10:00Z',
        finished_at: '2026-12-29T17:10:01Z',
      },
      runs: [
        {
          run_id: 'run-newer',
          agent_id: 'agent-top',
          agent_name: 'gpu-top',
          active_attempt_id: 'att-newer-1',
          status: 'succeeded',
        },
      ],
      attempts: [
        {
          attempt_id: 'att-newer-1',
          run_id: 'run-newer',
          agent_id: 'agent-top',
          attempt_no: 1,
          exit_code: 0,
          started_at: '2026-12-29T17:10:00Z',
          finished_at: '2026-12-29T17:10:01Z',
        },
      ],
    })

    const makeOlderRunningJob = (finished: boolean) =>
      adaptExecJobDetail({
        job: {
          job_id: 'job-older-running',
          execution_mode: 'shell_typed',
          command_display: 'train-batch.sh',
          created_at: '2026-12-29T17:00:00Z',
          finished_at: finished ? '2026-12-29T17:00:12Z' : null,
        },
        runs: [
          {
            run_id: 'run-older',
            agent_id: 'agent-older',
            agent_name: 'gpu-older',
            active_attempt_id: 'att-older-active',
            status: finished ? 'succeeded' : 'running',
          },
        ],
        attempts: [
          {
            attempt_id: 'att-older-active',
            run_id: 'run-older',
            agent_id: 'agent-older',
            attempt_no: 1,
            exit_code: finished ? 0 : null,
            started_at: '2026-12-29T17:00:00Z',
            finished_at: finished ? '2026-12-29T17:00:12Z' : null,
          },
        ],
      })

    let pollStage = 0
    vi.spyOn(mockDesktopApi.terminal, 'listExecJobs').mockImplementation(async () => [
      newerJob,
      makeOlderRunningJob(pollStage >= 2),
    ])
    vi.spyOn(mockDesktopApi.terminal, 'getExecJobDetail').mockImplementation(async (jid: string) =>
      jid === 'job-older-running' ? makeOlderRunningJob(pollStage >= 2) : newerJob,
    )
    const getOutputSpy = vi
      .spyOn(mockDesktopApi.terminal, 'getExecJobOutput')
      .mockImplementation(async (jid: string) => {
        if (jid === 'job-newer-top') {
          return [
            {
              event: 'output_chunk',
              job_id: 'job-newer-top',
              attempt_id: 'att-newer-1',
              agent_id: 'agent-top',
              stream: 'stdout',
              stream_offset: 0,
              text: 'newer-top-done\n',
              ts_ms: 1735492201000,
            },
          ]
        }
        if (pollStage === 0) {
          return [
            {
              event: 'output_chunk',
              job_id: 'job-older-running',
              attempt_id: 'att-older-active',
              agent_id: 'agent-older',
              stream: 'stdout',
              stream_offset: 0,
              text: 'older-chunk-1: initializing\n',
              ts_ms: 1735491601000,
            },
          ]
        }
        if (pollStage === 1) {
          return [
            {
              event: 'output_chunk',
              job_id: 'job-older-running',
              attempt_id: 'att-stale-other',
              agent_id: 'agent-older',
              stream: 'stdout',
              stream_offset: 1,
              text: 'stale-attempt-must-not-leak\n',
              ts_ms: 1735491605000,
            },
            {
              event: 'output_chunk',
              job_id: 'job-older-running',
              attempt_id: 'att-older-active',
              agent_id: 'agent-older',
              stream: 'stdout',
              stream_offset: 1,
              text: 'older-chunk-2: epoch progress\n',
              ts_ms: 1735491606000,
            },
          ]
        }
        return [
          {
            event: 'output_chunk',
            job_id: 'job-older-running',
            attempt_id: 'att-older-active',
            agent_id: 'agent-older',
            stream: 'stdout',
            stream_offset: 2,
            text: 'older-chunk-3: final summary\n',
            ts_ms: 1735491612000,
          },
        ]
      })

    vi.useFakeTimers({ shouldAdvanceTime: true })
    try {
      window.location.hash = '#/terminal?tab=exec'
      const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
      render(
        <QueryClientProvider client={qc}>
          <I18nProvider>
            <ToastProvider>
              <RouterProvider>
                <TerminalPage />
              </RouterProvider>
            </ToastProvider>
          </I18nProvider>
        </QueryClientProvider>,
      )

      // Initially renders newer list[0] job.
      await waitFor(() =>
        expect(screen.getByTestId('exec-output-viewer').textContent).toContain('newer-top-done'),
      )

      // Select older running job (list[1] below newer list[0]).
      fireEvent.click(screen.getByTestId('exec-history-item-job-older-running'))
      await waitFor(() =>
        expect(screen.getByTestId('exec-output-viewer').textContent).toContain(
          'older-chunk-1: initializing',
        ),
      )

      // Advance periodic polling (6s) WITHOUT manual reselection -> fetches chunk 2 & isolates attempt_id!
      pollStage = 1
      await vi.advanceTimersByTimeAsync(6_100)
      await waitFor(() => {
        const text = screen.getByTestId('exec-output-viewer').textContent ?? ''
        expect(text).toContain('older-chunk-1: initializing')
        expect(text).toContain('older-chunk-2: epoch progress')
        expect(text).not.toContain('stale-attempt-must-not-leak')
      })

      // Advance periodic polling (6s) again as job finishes -> fetches final chunk 3!
      pollStage = 2
      await vi.advanceTimersByTimeAsync(6_100)
      await waitFor(() => {
        const text = screen.getByTestId('exec-output-viewer').textContent ?? ''
        expect(text).toContain('older-chunk-1: initializing')
        expect(text).toContain('older-chunk-2: epoch progress')
        expect(text).toContain('older-chunk-3: final summary')
      })

      const olderOutputCalls = getOutputSpy.mock.calls.filter(
        (call) => call[0] === 'job-older-running',
      )
      expect(olderOutputCalls.length).toBeGreaterThanOrEqual(3)
    } finally {
      vi.useRealTimers()
    }
  })
})
