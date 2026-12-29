// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { describe, expect, it, vi, beforeEach, afterEach } from 'vitest'
import { sanitizeReplayOutput, stripAnsiToPlainText } from '@/components/terminal/replaySanitizer'
import {
  bytesToUuid,
  decodeMhssFrame,
  encodeMhssFrame,
  StreamFrameKind,
  WebTerminalStreamManager,
} from '@/components/terminal/terminalStreamManager'
import { buildSessionStreamWsUrl, type WebTerminalSession } from '@/api/terminal'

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

describe('Web TerminalHub Stream Manager & Restricted Replay Sanitizer', () => {
  let mgr: WebTerminalStreamManager

  beforeEach(() => {
    mgr = new WebTerminalStreamManager()
  })

  afterEach(() => {
    mgr.disposeForAccountEpoch(99)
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

  it('sanitizes side-effecting escape sequences during replay while preserving SGR & OSC 133', () => {
    const raw =
      '\x1b[32mOK\x1b[0m\x1b]52;c;ZXZpbA==\x07\x1b[6n\x1b[8;24;80t\x1b]133;A\x07\x07Done'
    const res = sanitizeReplayOutput(raw)
    expect(res.sanitized).toContain('\x1b[32mOK\x1b[0m')
    expect(res.sanitized).toContain('\x1b]133;A\x1b\\')
    expect(res.sanitized).not.toContain('52;c;')
    expect(res.sanitized).not.toContain('\x1b[6n')
    expect(res.sanitized).not.toContain('\x1b[8;24;80t')
    expect(res.sanitized).not.toContain('\x07')
    expect(stripAnsiToPlainText(res.sanitized)).toBe('OKDone')
  })

  it('fences output frames by (accountEpoch, streamId, outputGeneration), handles SnapshotBarrier & WebGL fallback, and wipes on account switch', () => {
    const pane = mgr.openOrFocusSession('tenant-1', SAMPLE_SESSION, { role: 'writer' })
    const internalEntry = (mgr as unknown as { internal: Map<string, { term: { write: unknown } }> }).internal.get(
      SAMPLE_SESSION.session_id,
    )!
    const callbacks: Array<() => void> = []
    internalEntry.term.write = vi.fn((_data: unknown, cb?: () => void) => {
      if (cb) callbacks.push(cb)
    })

    // Wrong accountEpoch rejected
    expect(
      mgr.ingestOutputChunk(
        SAMPLE_SESSION.session_id,
        999,
        pane.streamId,
        1,
        0,
        new TextEncoder().encode('wrong-epoch'),
      ),
    ).toBe(false)

    // SnapshotBarrier advances outputGeneration to 4
    expect(
      mgr.installSnapshotBarrier(SAMPLE_SESSION.session_id, 1, pane.streamId, 4, {
        barrier_seq: 1,
        at_offset: 100,
        cols: 120,
        rows: 32,
        state_b64: btoa('SNAP'),
      }),
    ).toBe(true)
    expect(pane.barrierPending).toBe(true)
    // Stale gen 3 rejected
    expect(
      mgr.ingestOutputChunk(
        SAMPLE_SESSION.session_id,
        1,
        pane.streamId,
        3,
        150,
        new TextEncoder().encode('stale-gen'),
      ),
    ).toBe(false)

    callbacks.shift()?.()
    expect(pane.barrierPending).toBe(false)

    // WebGL context loss transitions cleanly to DOM fallback
    mgr.handleWebglContextLoss(SAMPLE_SESSION.session_id)
    expect(pane.rendererMode).toBe('dom')
    expect(pane.webglFallbackReason).toBe('webglcontextlost')

    // Account switch immediately disposes all panes
    const disposed = mgr.disposeForAccountEpoch(2)
    expect(disposed).toBe(1)
    expect(mgr.reactiveState.openTabIds).toHaveLength(0)
  })
})
