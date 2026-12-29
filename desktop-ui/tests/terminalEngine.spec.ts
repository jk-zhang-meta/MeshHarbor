// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { sanitizeReplayOutput, stripAnsiToPlainText } from '@/features/terminal/engine/replaySanitizer'
import {
  TerminalStreamManager,
  type StreamTransportBridge,
} from '@/features/terminal/engine/terminalStreamManager'
import { createMockTerminalState } from '@/platform/mockTerminalData'

function makeTransportRecorder() {
  const openCalls: Array<{ sessionId: string; accountEpoch: number }> = []
  const ackBytesCalls: Array<{
    accountEpoch: number
    streamId: string
    outputGeneration: number
    creditBytes: number
  }> = []
  const ackBarrierCalls: Array<{
    accountEpoch: number
    streamId: string
    outputGeneration: number
    barrierSeq: number
  }> = []
  const resizeCalls: Array<{ cols: number; rows: number; resize_seq: number }> = []
  const inputCalls: Array<{ bytes: Uint8Array }> = []
  const closeCalls: Array<{ accountEpoch: number; streamId: string }> = []
  const disposeEpochCalls: string[] = []
  let seq = 1

  const transport: StreamTransportBridge = {
    async openStream(input) {
      openCalls.push({ sessionId: input.sessionId, accountEpoch: input.accountEpoch })
      return { streamId: `stream-${seq++}`, outputGeneration: 1 }
    },
    async sendInput(_ep, _sid, _gen, bytes) {
      inputCalls.push({ bytes })
    },
    async ackBytes(accountEpoch, streamId, outputGeneration, creditBytes) {
      ackBytesCalls.push({ accountEpoch, streamId, outputGeneration, creditBytes })
    },
    async ackSnapshotBarrier(accountEpoch, streamId, outputGeneration, barrierSeq) {
      ackBarrierCalls.push({ accountEpoch, streamId, outputGeneration, barrierSeq })
    },
    async sendResize(_ep, _sid, _gen, payload) {
      resizeCalls.push({
        cols: payload.cols,
        rows: payload.rows,
        resize_seq: payload.resize_seq,
      })
    },
    async closeStream(accountEpoch, streamId) {
      closeCalls.push({ accountEpoch, streamId })
    },
    async disposeEpoch(reason) {
      disposeEpochCalls.push(reason)
    },
  }

  return {
    transport,
    openCalls,
    ackBytesCalls,
    ackBarrierCalls,
    resizeCalls,
    inputCalls,
    closeCalls,
    disposeEpochCalls,
  }
}

describe('Restricted Replay Sanitizer', () => {
  it('strips OSC 52, OSC 4/10/11/12, DA/DSR/CPR, window ops, BEL, Kitty/Sixel and oversized DCS/APC', () => {
    const oversizedPayload = `\x1bP${'A'.repeat(5000)}\x1b\\`
    const payload = [
      '\x1b[1;32mSafe Green CJK 你好 🚀\x1b[0m',
      '\x1b]133;A\x07',
      '\x1b]52;c;ZXZpbA==\x07',
      '\x1b]10;?\x07',
      '\x1b]11;rgb:00/00/00\x1b\\',
      '\x1b]4;1;?\x07',
      '\x1b]12;?\x07',
      '\x1b[c',
      '\x1b[>0c',
      '\x1b[6n',
      '\x1b[?6n',
      '\x1b[8;40;120t',
      '\x1b[>0q',
      '\x1b[?2004$p',
      '\x1b_Ga=T,f=100;AAAA\x1b\\',
      '\x1bP0;1q#0;2;0;0;0\x1b\\',
      oversizedPayload,
      'Bell\x07End',
    ].join('')

    const res = sanitizeReplayOutput(payload)
    expect(res.sanitized).toContain('\x1b[1;32mSafe Green CJK 你好 🚀\x1b[0m')
    expect(res.sanitized).toContain('\x1b]133;A\x1b\\')
    expect(res.sanitized).toContain('BellEnd')
    expect(res.sanitized).not.toContain('52;c;')
    expect(res.sanitized).not.toContain('\x1b[6n')
    expect(res.sanitized).not.toContain('\x1b[c')
    expect(res.sanitized).not.toContain('\x1b[8;40;120t')
    expect(res.sanitized).not.toContain('_Ga=T')
    expect(res.sanitized).not.toContain('\x07')
    expect(res.strippedCount).toBeGreaterThanOrEqual(15)
    expect(res.strippedKinds).toEqual(
      expect.arrayContaining([
        'osc_52',
        'osc_10',
        'osc_11',
        'csi_da',
        'csi_dsr',
        'csi_window',
        'kitty_graphics',
        'sixel_graphics',
        'oversized_graphics',
        'bel',
      ]),
    )

    const plain = stripAnsiToPlainText(res.sanitized)
    expect(plain).toContain('Safe Green CJK 你好 🚀')
    expect(plain).toContain('BellEnd')
  })
})

describe('TerminalStreamManager fencing, flow control, barriers, WebGL fallback & route persistence', () => {
  let manager: TerminalStreamManager
  let rec: ReturnType<typeof makeTransportRecorder>
  let sessions: ReturnType<typeof createMockTerminalState>['sessions']

  beforeEach(() => {
    rec = makeTransportRecorder()
    manager = new TerminalStreamManager(rec.transport, 10)
    sessions = createMockTerminalState().sessions
  })

  afterEach(() => {
    manager.destroy()
  })

  it('preserves open tabs, split panes and live streams across viewport detach/reattach (route switches) with zero reconnect', async () => {
    const s0 = sessions[0]!
    const s1 = sessions[1]!

    await manager.openOrFocusSession(s0)
    await manager.openOrFocusSession(s1, { inSplit: true })
    expect(rec.openCalls).toHaveLength(2)

    const hostA = document.createElement('div')
    const detachA = manager.attachViewport(s0.session_id, hostA)
    expect(manager.getSnapshot().panes[s0.session_id]?.visible).toBe(true)

    // Simulate navigating away: Terminal -> Devices -> VPN
    detachA()
    expect(manager.getSnapshot().panes[s0.session_id]?.visible).toBe(false)
    expect(manager.getSnapshot().openTabIds).toEqual([s0.session_id, s1.session_id])
    expect(manager.getSnapshot().splitTabId).toBe(s1.session_id)

    // Return to Terminal: re-focusing existing session must NOT re-open stream!
    await manager.openOrFocusSession(s0)
    expect(rec.openCalls).toHaveLength(2)
    expect(rec.closeCalls).toHaveLength(0)
  })

  it('immediately disposes all streams on accountEpoch change and drops stale frames/callbacks', async () => {
    const s0 = sessions[0]!
    const opened = await manager.openOrFocusSession(s0)
    expect(manager.getSnapshot().openTabIds).toHaveLength(1)

    // Intercept async write callback to simulate an in-flight write finishing AFTER epoch bump
    const paneInternal = (manager as unknown as { panes: Map<string, { term: { write: unknown } }> }).panes.get(
      s0.session_id,
    )!
    const pendingCbs: Array<() => void> = []
    paneInternal.term.write = vi.fn((_data: unknown, cb?: () => void) => {
      if (cb) pendingCbs.push(cb)
    })

    const chunk = new TextEncoder().encode('hello-before-logout')
    manager.ingestOutputFrame(s0.session_id, 10, opened.streamId, 1, 0, chunk)
    expect(rec.ackBytesCalls).toHaveLength(0)

    // Account switch bumps epoch 10 -> 11: immediately disposes all streams & tabs
    const disposed = manager.disposeForAccountEpoch(11, 'account_switched')
    expect(disposed).toBe(1)
    expect(manager.getSnapshot().openTabIds).toHaveLength(0)
    expect(Object.keys(manager.getSnapshot().panes)).toHaveLength(0)
    expect(rec.closeCalls).toEqual([{ accountEpoch: 10, streamId: opened.streamId }])
    expect(rec.disposeEpochCalls).toContain('account_switched')

    // Late write callback from epoch 10 fires AFTER disposal — MUST NOT ack credits!
    pendingCbs.forEach((cb) => cb())
    expect(rec.ackBytesCalls).toHaveLength(0)
  })

  it('replenishes byte credits strictly inside xterm.write callback and enforces SnapshotBarrier ordering', async () => {
    const s0 = sessions[0]!
    const opened = await manager.openOrFocusSession(s0)
    const paneInternal = (manager as unknown as { panes: Map<string, { term: { write: unknown } }> }).panes.get(
      s0.session_id,
    )!
    const writeQueue: Array<{ data: unknown; cb?: () => void }> = []
    paneInternal.term.write = vi.fn((data: unknown, cb?: () => void) => {
      writeQueue.push({ data, cb })
    })

    const bytesA = new TextEncoder().encode('chunk-12345')
    manager.ingestOutputFrame(s0.session_id, 10, opened.streamId, 1, 0, bytesA)
    // Credit must NOT be acked before callback executes
    expect(rec.ackBytesCalls).toHaveLength(0)

    writeQueue.shift()?.cb?.()
    expect(rec.ackBytesCalls).toEqual([
      {
        accountEpoch: 10,
        streamId: opened.streamId,
        outputGeneration: 1,
        creditBytes: bytesA.byteLength,
      },
    ])

    // Install SnapshotBarrier(outputGeneration=3, at_offset=500, barrier_seq=9)
    const ok = manager.installSnapshotBarrier(s0.session_id, 10, opened.streamId, 3, {
      barrier_seq: 9,
      at_offset: 500,
      resize_seq: 1,
      cols: 120,
      rows: 34,
      degraded: false,
      state_b64: btoa('SNAPSHOT_STATE'),
      parser_carry_b64: '',
    })
    expect(ok).toBe(true)
    expect(manager.getSnapshot().panes[s0.session_id]?.barrierPending).toBe(true)

    // Stale generation (gen=2 < 3) is strictly dropped!
    expect(
      manager.ingestOutputFrame(
        s0.session_id,
        10,
        opened.streamId,
        2,
        600,
        new TextEncoder().encode('stale'),
      ),
    ).toBe(false)

    // Pre-offset live chunk (offset=400 < 500) queued during barrier must be filtered out on flush,
    // while offset=500 (>= 500) is preserved and written strictly AFTER barrier completes!
    manager.ingestOutputFrame(
      s0.session_id,
      10,
      opened.streamId,
      3,
      400,
      new TextEncoder().encode('before-offset'),
    )
    manager.ingestOutputFrame(
      s0.session_id,
      10,
      opened.streamId,
      3,
      500,
      new TextEncoder().encode('after-offset'),
    )
    expect(rec.ackBarrierCalls).toHaveLength(0)

    // Complete SnapshotBarrier write callback
    writeQueue.shift()?.cb?.()
    expect(rec.ackBarrierCalls).toEqual([
      {
        accountEpoch: 10,
        streamId: opened.streamId,
        outputGeneration: 3,
        barrierSeq: 9,
      },
    ])
    expect(manager.getSnapshot().panes[s0.session_id]?.barrierPending).toBe(false)
    // Only the post-offset chunk (`after-offset`) should have been flushed to xterm.write
    expect(writeQueue).toHaveLength(1)
    expect(new TextDecoder().decode(writeQueue[0]!.data as Uint8Array)).toBe('after-offset')
  })

  it('handles webglcontextlost gracefully with DOM fallback and prevents 0x0 or Watcher PTY resize', async () => {
    const s0 = sessions[0]!
    await manager.openOrFocusSession(s0, { role: 'observer' })

    const zeroEl = document.createElement('div')
    // 0x0 container MUST never emit Resize
    manager.attachViewport(s0.session_id, zeroEl)
    expect(manager.fitAndEmitWriterResize(s0.session_id, zeroEl)).toBe(false)
    expect(rec.resizeCalls).toHaveLength(0)

    // WebGL context loss transitions cleanly to DOM fallback with explicit reason
    manager.handleWebglContextLoss(s0.session_id, 'webglcontextlost')
    const snap = manager.getSnapshot().panes[s0.session_id]!
    expect(snap.rendererMode).toBe('dom')
    expect(snap.webglFallbackReason).toBe('webglcontextlost')
  })
})
