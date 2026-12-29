// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { describe, expect, it, vi, beforeEach, afterEach } from 'vitest'
import {
  IncrementalReplaySanitizer,
  sanitizeReplayOutput,
  stripAnsiToPlainText,
} from '@/components/terminal/replaySanitizer'
import {
  bytesToUuid,
  decodeMhssFrame,
  encodeMhssFrame,
  StreamFrameKind,
  WebTerminalStreamManager,
} from '@/components/terminal/terminalStreamManager'
import {
  adaptDirectorySessionRow,
  adaptExecJobList,
  adaptSnippetList,
  buildSessionStreamWsUrl,
  toServerCreateExecJobPayload,
  type WebTerminalSession,
} from '@/api/terminal'

const SAMPLE_SESSION: WebTerminalSession = {
  session_id: '7d1f2a10-4b88-4c11-9e12-100000000001',
  short_id: '7d1f2a10',
  agent_id: '676000000000000000000004',
  host_incarnation: '8a112233-4455-4666-8777-8899aabbcc01',
  device_name: 'siat63',
  name: 'llama-finetune',
  tags: ['gpu', 'prod'],
  remote_user: 'mlops',
  principal_id: 'alex@meshharbor.dev',
  cwd: '/srv/models',
  fg_process: 'python train.py',
  process_state: 'running',
  connectivity_state: 'online',
  attachment_state: 'attached',
  recording_state: 'active',
  pinned: true,
  writer_gen: 2,
  writer_device: 'web',
  watcher_count: 0,
  carrier_kind: 'direct',
  carrier_rtt_ms: 14,
  created_at_ms: Date.now() - 60_000,
  duration_secs: 60,
  exit_code: null,
  cols: 120,
  rows: 32,
  persistence_caps: {
    survives_daemon_restart: 'yes',
    survives_package_upgrade: 'yes',
    survives_user_logout: 'yes',
    survives_host_crash: 'no',
    survives_reboot: 'no',
  },
  latency: { local_sched_ms: 1.8, transport_rtt_ms: 14.2, pty_commit_ms: 3.0 },
  command_blocks: [],
  recording_manifest: {
    session_id: '7d1f2a10-4b88-4c11-9e12-100000000001',
    recording_state: 'active',
    completeness: 'complete',
    pinned: true,
    total_bytes: 1024,
    duration_ms: 5000,
    cols: 120,
    rows: 32,
    compaction_gaps: [],
  },
  tail_lines: ['ready'],
}

class FakeWebSocket {
  static OPEN = 1
  static instances: FakeWebSocket[] = []
  public readyState = FakeWebSocket.OPEN
  public binaryType = 'arraybuffer'
  public sent: Uint8Array[] = []
  public onmessage: ((ev: { data: ArrayBuffer }) => void) | null = null
  public onerror: ((ev: Event) => void) | null = null
  public onclose: ((ev: { wasClean: boolean; code: number; reason: string }) => void) | null = null
  public closed = false

  constructor(public readonly url: string) {
    FakeWebSocket.instances.push(this)
  }

  send(data: Uint8Array) {
    this.sent.push(new Uint8Array(data))
  }

  close() {
    this.closed = true
    this.readyState = 3
  }

  emitBinary(bytes: Uint8Array) {
    const ab = bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength)
    this.onmessage?.({ data: ab as ArrayBuffer })
  }
}

describe('Web TerminalHub Stream Manager, DTO Adapters & Restricted Replay Sanitizer', () => {
  let mgr: WebTerminalStreamManager
  const origWebSocket = globalThis.WebSocket

  beforeEach(() => {
    FakeWebSocket.instances = []
    mgr = new WebTerminalStreamManager()
  })

  afterEach(() => {
    mgr.disposeGlobalListeners()
    mgr.disposeForAccountEpoch(99)
    globalThis.WebSocket = origWebSocket
  })

  it('builds exact bounded WSS stream endpoint URL', () => {
    const url = buildSessionStreamWsUrl('6760000000000000000000aa', SAMPLE_SESSION.session_id, 'attach')
    expect(url).toContain('/api/tenant/6760000000000000000000aa/ssh-directory/sessions/')
    expect(url).toContain('/stream?mode=attach&initial_credits=262144')
  })

  it('roundtrips MHSS binary wire frames cleanly', () => {
    const sid = '11111111-2222-4333-8444-555555555555'
    const payload = new TextEncoder().encode('hello-wss')
    const wire = encodeMhssFrame(StreamFrameKind.Output, 7, sid, 4, payload)
    const decoded = decodeMhssFrame(wire)
    expect(decoded).not.toBeNull()
    expect(decoded!.kind).toBe(StreamFrameKind.Output)
    expect(Number(decoded!.accountEpoch)).toBe(7)
    expect(bytesToUuid(decoded!.streamIdBytes)).toBe(sid)
    expect(Number(decoded!.outputGeneration)).toBe(4)
    expect(new TextDecoder().decode(decoded!.payload)).toBe('hello-wss')
  })

  it('P2 #4: IncrementalReplaySanitizer strips split OSC 52 / CSI DSR across chunk boundaries while preserving CJK & Emoji', () => {
    const san = new IncrementalReplaySanitizer()
    const rocket = '🚀'
    const parts = [
      '终端',
      rocket[0]!,
      rocket[1]!,
      '\x1b]52;c;ZXZ',
      'pbA==\x07',
      '\x1b[6',
      'n',
      '\x1b[32mOK\x1b[0m',
      '\x1b]133;A\x07',
    ]
    let out = ''
    let stripped = 0
    for (const p of parts) {
      const r = san.push(p)
      out += r.sanitized
      stripped += r.strippedCount
    }
    const fin = san.flush()
    out += fin.sanitized
    stripped += fin.strippedCount

    expect(out).toBe('终端🚀\x1b[32mOK\x1b[0m\x1b]133;A\x1b\\')
    expect(stripped).toBe(2)
    expect(stripAnsiToPlainText(out)).toBe('终端🚀OK')

    const single = sanitizeReplayOutput('\x1b[32mOK\x1b[0m\x1b]52;c;ZXZpbA==\x07\x1b[6n\x1b[8;24;80t\x07Done')
    expect(stripAnsiToPlainText(single.sanitized)).toBe('OKDone')
  })

  it('P1 #10 & #11: Phase 2/4 DTO adapters handle real bare SshSessionRow, bare-array jobs/snippets, and snake_case Exec payloads', () => {
    // Real SshSessionRow lacks tail_lines, latency, command_blocks, cols, rows!
    const adaptedRow = adaptDirectorySessionRow({
      session_id: '22222222-3333-4444-8555-666666666666',
      agent_id: '676000000000000000000009',
      process_state: 'running',
      connectivity_state: 'online',
      attachment_state: 'detached',
      recording_state: 'unavailable',
    })
    expect(adaptedRow.tail_lines).toEqual([])
    expect(adaptedRow.latency.local_sched_ms).toBeNull()
    expect(adaptedRow.persistence_caps.survives_daemon_restart).toBe('unknown')

    // Opening a real bare SshSessionRow must NEVER throw!
    const barePane = mgr.openOrFocusSession('t1', adaptedRow)
    expect(barePane.sessionId).toBe(adaptedRow.session_id)

    const payload = toServerCreateExecJobPayload({
      target_agent_ids: ['a1', 'a2'],
      command: 'nvidia-smi -L',
      execution_mode: 'Argv',
      public_params: { env: 'prod' },
      secret_params: { token: 'real-secret-value' },
      timeout_secs: 60,
    })
    expect(payload.execution_mode).toBe('argv')
    expect(payload.agent_ids).toEqual(['a1', 'a2'])
    expect(payload.program).toBe('nvidia-smi')
    expect(payload.args).toEqual(['-L'])
    expect(payload.secret_params).toEqual({ token: 'real-secret-value' })

    const jobs = adaptExecJobList([
      {
        job: { job_id: 'j1', command: 'uptime', execution_mode: 'shell_typed' },
        runs: [{ run_id: 'r1', agent_id: 'a1', agent_name: 'gpu-1', state: 'running' }],
        attempts: [{ attempt_id: 'att1', run_id: 'r1', agent_id: 'a1', state: 'running' }],
      },
    ])
    expect(jobs).toHaveLength(1)
    expect(jobs[0]!.runs[0]!.attempt_id).toBe('att1')

    const snippets = adaptSnippetList([
      {
        snippet_id: 'sn-1',
        name: 'Check Disk',
        execution_mode: 'raw_shell_template',
        script: 'df -h',
        params_schema: [],
      },
    ])
    expect(snippets).toHaveLength(1)
    expect(snippets[0]!.execution_mode).toBe('RawShellTemplate')
  })

  it('P1 #2, #12, #13, #24 & P2 #6, #9: live WSS learns streamId from Ready, queues pre-Ready input, decodes UTF-8 snapshots as bytes, sends Resize Control frame, and disposes globally on mh:account-cleared', () => {
    globalThis.WebSocket = FakeWebSocket as unknown as typeof WebSocket

    const pane = mgr.openOrFocusSession('tenant-live', SAMPLE_SESSION, {
      role: 'writer',
      connectLiveWs: true,
    })
    expect(pane.connectionState).toBe('connecting')
    expect(pane.wireReady).toBe(false)
    expect(pane.streamId).toBe('')
    expect(FakeWebSocket.instances).toHaveLength(1)
    const ws = FakeWebSocket.instances[0]!

    // Input sent before Ready is queued rather than sent with an invented client UUID!
    const internalEntry = (
      mgr as unknown as {
        internal: Map<
          string,
          {
            term: { write: unknown }
            fitAddon: { proposeDimensions: () => { cols: number; rows: number } }
            state: typeof pane
          }
        >
        sendBinaryInput: (entry: unknown, bytes: Uint8Array) => void
      }
    ).internal.get(SAMPLE_SESSION.session_id)!
    const writePayloads: Array<Uint8Array | string> = []
    internalEntry.term.write = vi.fn((data: Uint8Array | string, cb?: () => void) => {
      writePayloads.push(data)
      cb?.()
    })
    ;(mgr as unknown as { sendBinaryInput: (entry: unknown, bytes: Uint8Array) => void }).sendBinaryInput(
      internalEntry,
      new TextEncoder().encode('ls\n'),
    )
    expect(ws.sent).toHaveLength(0)

    // Server sends Ready with server-minted UUID + wire epoch = 1!
    const serverStreamUuid = 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee'
    ws.emitBinary(encodeMhssFrame(StreamFrameKind.Ready, 1, serverStreamUuid, 1, new Uint8Array(0)))

    expect(pane.connectionState).toBe('ready')
    expect(pane.wireReady).toBe(true)
    expect(pane.streamId).toBe(serverStreamUuid)
    expect(pane.wireAccountEpoch).toBe(1)

    // Queued input flushed using the server-minted stream UUID!
    const inputFrame = ws.sent
      .map(decodeMhssFrame)
      .find((f) => f && f.kind === StreamFrameKind.Input)
    expect(inputFrame).toBeTruthy()
    expect(bytesToUuid(inputFrame!.streamIdBytes)).toBe(serverStreamUuid)
    expect(new TextDecoder().decode(inputFrame!.payload)).toBe('ls\n')

    // P2 #6: UTF-8 multi-byte SnapshotBarrier decodes cleanly as Uint8Array bytes (not broken atob UTF-16)!
    const utf8Snap = new TextEncoder().encode('中文终端 🚀')
    const snapB64 = btoa(String.fromCharCode(...utf8Snap))
    expect(
      mgr.installSnapshotBarrier(SAMPLE_SESSION.session_id, 1, serverStreamUuid, 2, {
        barrier_seq: 1,
        at_offset: 64,
        cols: 120,
        rows: 32,
        state_b64: snapB64,
      }),
    ).toBe(true)
    const lastWrite = writePayloads[writePayloads.length - 1]
    expect(lastWrite instanceof Uint8Array).toBe(true)
    expect(new TextDecoder().decode(lastWrite as Uint8Array)).toBe('\x1bc中文终端 🚀')

    // P2 #9: Writer fitIfWriter emits authorized Control resize frame with monotonic resize_seq!
    internalEntry.state.visible = true
    internalEntry.fitAddon.proposeDimensions = () => ({ cols: 140, rows: 40 })
    const fakeEl = { clientWidth: 1000, clientHeight: 600 } as HTMLElement
    expect(mgr.fitIfWriter(SAMPLE_SESSION.session_id, fakeEl)).toBe(true)
    const resizeFrames = ws.sent
      .map(decodeMhssFrame)
      .filter((f) => f && f.kind === StreamFrameKind.Control)
    const lastResize = JSON.parse(
      new TextDecoder().decode(resizeFrames[resizeFrames.length - 1]!.payload),
    ) as { op: string; cols: number; rows: number; resize_seq: number }
    expect(lastResize.op).toBe('resize')
    expect(lastResize.cols).toBe(140)
    expect(lastResize.rows).toBe(40)
    expect(lastResize.resize_seq).toBe(1)

    // P1 #24: Server-acknowledged control transition switches to observer cleanly
    mgr.applyServerControlTransition('tenant-live', SAMPLE_SESSION, {
      ok: true,
      status: 'watching',
      role: 'observer',
      writer_gen: 3,
    })
    expect(pane.role).toBe('observer')
    expect(pane.writerGen).toBe(3)

    // P1 #2: Global `mh:account-cleared` disposes singleton panes even with NO Vue component mounted!
    window.dispatchEvent(new CustomEvent('mh:account-cleared', { detail: { epoch: 5 } }))
    expect(mgr.reactiveState.openTabIds).toHaveLength(0)
    expect(Object.keys(mgr.reactiveState.panes)).toHaveLength(0)
    expect(ws.closed).toBe(true)
  })
})
