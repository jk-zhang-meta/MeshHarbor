// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
/**
 * Wave 2 unit & composable specs for:
 *  - Tiered recovery ladder + stationary 0fps suppression (`rc-decode-recovery.ts`)
 *  - Make-before-break standby peer generation guard (`createStandbyHandoverState`)
 *  - Full `useRemoteControl` watchdog tier 1->4 escalation, standby atomic ownership swap,
 *    old-generation late frame/event rejection, and `cursor:clip` auto-PointerLock.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { ref } from 'vue'
import { createPinia, setActivePinia } from 'pinia'

vi.mock('@/api/client', () => ({ api: { get: vi.fn(async () => ({ ice_servers: [] })) } }))

import {
  createRecoveryLadder,
  createStandbyHandoverState,
} from '@/workers/rc-decode-recovery'
import { useRemoteControl } from '@/composables/useRemoteControl'
import { useWsStore } from '@/stores/ws'
import type { Agent } from '@/stores/agents'

describe('Wave 2 — pure RecoveryLadder & StandbyHandoverState', () => {
  it('progresses cleanly through keyframe -> decoder-reset -> standby-handover -> reconnect without emitting ice-restart', () => {
    const ladder = createRecoveryLadder({
      keyframeAfterMs: 2500,
      decoderResetAfterMs: 5000,
      standbyHandoverAfterMs: 8000,
      reconnectAfterMs: 18000,
    })
    const base = { mediaAdvanced: false, transportAlive: true, stationary: false, hasCustomDecoder: true }

    expect(ladder.evaluate({ ...base, nowMs: 1000 })).toBe('none')
    expect(ladder.evaluate({ ...base, nowMs: 3400 })).toBe('none')
    expect(ladder.evaluate({ ...base, nowMs: 3500 })).toBe('keyframe')
    expect(ladder.evaluate({ ...base, nowMs: 4500 })).toBe('none')
    expect(ladder.evaluate({ ...base, nowMs: 6000 })).toBe('decoder-reset')
    // Must step straight from decoder-reset to standby-handover with zero ice-restart reoffer.
    expect(ladder.evaluate({ ...base, nowMs: 9000 })).toBe('standby-handover')
    expect(ladder.evaluate({ ...base, nowMs: 19000 })).toBe('reconnect')
  })

  it('skips Tier 2 decoder-reset when session has no custom decoder', () => {
    const ladder = createRecoveryLadder()
    const base = { mediaAdvanced: false, transportAlive: false, stationary: false, hasCustomDecoder: false }
    expect(ladder.evaluate({ ...base, nowMs: 0 })).toBe('none')
    expect(ladder.evaluate({ ...base, nowMs: 2500 })).toBe('keyframe')
    expect(ladder.evaluate({ ...base, nowMs: 5000 })).toBe('none')
    expect(ladder.evaluate({ ...base, nowMs: 8000 })).toBe('standby-handover')
    expect(ladder.evaluate({ ...base, nowMs: 18000 })).toBe('reconnect')
  })

  it('suppresses all recovery tiers indefinitely when host desktop is stationary (0fps)', () => {
    const ladder = createRecoveryLadder()
    for (let t = 0; t <= 60_000; t += 1000) {
      expect(
        ladder.evaluate({
          nowMs: t,
          mediaAdvanced: false,
          transportAlive: true,
          stationary: true,
          hasCustomDecoder: true,
        }),
      ).toBe('none')
      expect(ladder.currentTier).toBe(0)
    }
    // Real stall after stationary period still starts cleanly from Tier 1.
    expect(
      ladder.evaluate({
        nowMs: 61_000,
        mediaAdvanced: false,
        transportAlive: false,
        stationary: false,
        hasCustomDecoder: true,
      }),
    ).toBe('none')
    expect(
      ladder.evaluate({
        nowMs: 63_500,
        mediaAdvanced: false,
        transportAlive: false,
        stationary: false,
        hasCustomDecoder: true,
      }),
    ).toBe('keyframe')
  })

  it('StandbyHandoverState swaps atomically only after BOTH ICE and first frame, rejecting old gens', () => {
    const g = createStandbyHandoverState()
    const g1 = g.setPrimary('sess-1')
    expect(g1).toBe(1)
    expect(g.acceptsGeneration(1)).toBe(true)

    const g2 = g.beginStandby('sess-2')
    expect(g2).toBe(2)
    // Primary remains active while standby warms up.
    expect(g.acceptsGeneration(1)).toBe(true)
    expect(g.acceptsGeneration(2)).toBe(false)
    expect(g.canCommitStandby(2)).toBe(false)

    // ICE connected alone is not enough.
    g.markStandbyIceConnected(2)
    expect(g.canCommitStandby(2)).toBe(false)
    expect(g.commitStandby()).toBeNull()

    // First frame rendered completes the make-before-break readiness gate.
    g.markStandbyFirstFrame(2)
    expect(g.canCommitStandby(2)).toBe(true)
    const swap = g.commitStandby()
    expect(swap).toEqual({
      previousGen: 1,
      previousSessionId: 'sess-1',
      activeGen: 2,
      activeSessionId: 'sess-2',
    })
    expect(g.acceptsGeneration(1)).toBe(false)
    expect(g.acceptsGeneration(2)).toBe(true)
  })
})

describe('Wave 2 — useRemoteControl tiered handover ladder & cursor:clip integration', () => {
  const AGENT_ID = '69f0000000000000000000c9'
  const TENANT_ID = '69f0000000000000000000a9'
  const S1 = '69f0000000000000000000d1'
  const S2 = '69f0000000000000000000d2'

  class FakeChannel {
    readyState: 'connecting' | 'open' | 'closed' = 'connecting'
    binaryType = 'blob'
    onopen: (() => void) | null = null
    onclose: (() => void) | null = null
    onmessage: ((ev: { data: unknown }) => void) | null = null
    sent: unknown[] = []
    constructor(readonly label: string) {}
    send(d: unknown) {
      this.sent.push(d)
    }
    open() {
      this.readyState = 'open'
      this.onopen?.()
    }
    emit(data: unknown) {
      this.onmessage?.({ data })
    }
    close() {
      if (this.readyState === 'closed') return
      this.readyState = 'closed'
      this.onclose?.()
    }
  }

  class FakePc {
    static all: FakePc[] = []
    connectionState = 'new'
    closed = false
    transportBytes = 100
    framesDecoded = 0
    channels: FakeChannel[] = []
    onconnectionstatechange: (() => void) | null = null
    ontrack: ((ev: { track: MediaStreamTrack; receiver?: unknown }) => void) | null = null
    onicecandidate: ((ev: { candidate: unknown }) => void) | null = null
    restartIce = vi.fn()
    constructor(public config: unknown) {
      FakePc.all.push(this)
    }
    createDataChannel(label: string) {
      const c = new FakeChannel(label)
      this.channels.push(c)
      return c
    }
    addTransceiver() {
      return {}
    }
    getConfiguration() {
      return this.config
    }
    setConfiguration(c: unknown) {
      this.config = c
    }
    async getStats() {
      const entries: Array<[string, Record<string, unknown>]> = [
        ['T1', { id: 'T1', type: 'transport', selectedCandidatePairId: 'P1' }],
        [
          'P1',
          {
            id: 'P1',
            type: 'candidate-pair',
            bytesReceived: this.transportBytes,
            nominated: true,
            state: 'succeeded',
          },
        ],
      ]
      if (this.framesDecoded > 0) {
        entries.push([
          'V1',
          {
            id: 'V1',
            type: 'inbound-rtp',
            kind: 'video',
            mediaType: 'video',
            framesDecoded: this.framesDecoded,
            bytesReceived: this.transportBytes,
          },
        ])
      }
      return new Map<string, unknown>(entries)
    }
    createOffer = vi.fn(async () => ({ type: 'offer', sdp: 'v=0\r\n' }))
    async setLocalDescription() {}
    async setRemoteDescription() {}
    async addIceCandidate() {}
    close() {
      this.closed = true
      this.connectionState = 'closed'
    }
    setState(s: string) {
      this.connectionState = s
      this.onconnectionstatechange?.()
    }
    getReceivers() {
      return []
    }
    getTransceivers() {
      return []
    }
    getSenders() {
      return []
    }
  }

  class FakeWorker {
    static all: FakeWorker[] = []
    onmessage: ((ev: { data: unknown }) => void) | null = null
    posted: Array<{ msg: Record<string, unknown> }> = []
    terminated = false
    constructor() {
      FakeWorker.all.push(this)
    }
    postMessage(msg: unknown) {
      this.posted.push({ msg: msg as Record<string, unknown> })
    }
    emit(msg: Record<string, unknown>) {
      this.onmessage?.({ data: msg })
    }
    terminate() {
      this.terminated = true
    }
  }

  class FakeOffscreenCanvas {
    constructor(public width = 2, public height = 2) {}
  }

  function makeRig(caps?: {
    video?: string[]
    input?: string[]
    files?: string[]
    rpc?: string[]
    audio?: string[]
    transports?: string[]
  }) {
    setActivePinia(createPinia())
    const ws = useWsStore()
    const sent: Record<string, unknown>[] = []
    const handlers = new Map<string, Set<(m: Record<string, unknown>) => void>>()
    ws.sendRaw = (m: unknown) => {
      if (ws.status === 'connected') sent.push(m as Record<string, unknown>)
    }
    ws.onRcMessage = (t: string, h: (m: Record<string, unknown>) => void) => {
      let s = handlers.get(t)
      if (!s) {
        s = new Set()
        handlers.set(t, s)
      }
      s.add(h)
      return () => {
        handlers.get(t)?.delete(h)
      }
    }
    ws.forceRedial = vi.fn()
    ws.setTenantAffinity = vi.fn()
    ws.getDialedTid = () => TENANT_ID
    ws.status = 'connected'
    globalThis.fetch = vi.fn(async () => ({})) as unknown as typeof fetch

    const agentRef = ref<Agent | null>({
      id: AGENT_ID,
      name: 'winhost-wave2',
      is_online: true,
      os: 'windows',
      capabilities: {
        transports: caps?.transports ?? ['webrtc', 'data-channel-vp9-444'],
        codecs: ['vp9', 'h264'],
        video: caps?.video ?? ['chunk-framing', 'dc-fec', 'lossless-tiles', 'frame-telemetry'],
        input: caps?.input ?? ['mouse-rel', 'cursor-clip'],
        files: caps?.files ?? [],
        rpc: caps?.rpc ?? [],
        audio: caps?.audio ?? [],
      },
    } as unknown as Agent)

    const rc = useRemoteControl(agentRef, { userId: () => 'user-1' })
    return {
      rc,
      ws,
      sent,
      deliver(m: Record<string, unknown>) {
        for (const h of [...(handlers.get(String(m.t)) ?? [])]) h(m)
      },
      sentOf: (t: string) => sent.filter((m) => m.t === t),
      pc: (idx = FakePc.all.length - 1) => FakePc.all[idx]!,
      chan: (pc: FakePc, label: string) => pc.channels.find((c) => c.label === label)!,
    }
  }

  beforeEach(() => {
    FakePc.all = []
    FakeWorker.all = []
    vi.stubGlobal('RTCPeerConnection', FakePc)
    vi.stubGlobal('Worker', FakeWorker)
    vi.stubGlobal('OffscreenCanvas', FakeOffscreenCanvas)
    vi.stubGlobal('VideoDecoder', {
      isConfigSupported: vi.fn(async () => ({ supported: true })),
    })
    Object.defineProperty(globalThis.navigator, 'mediaCapabilities', {
      configurable: true,
      value: { decodingInfo: vi.fn(async () => ({ supported: true, smooth: true, powerEfficient: true })) },
    })
    vi.useFakeTimers()
    vi.setSystemTime(1_800_000_000_000)
  })

  afterEach(() => {
    vi.useRealTimers()
    vi.unstubAllGlobals()
  })

  it('suppresses spurious recovery on stationary 0fps desktop, then climbs keyframe -> decoder-reset -> standby-handover on stall & swaps standby atomically', async () => {
    const rig = makeRig()
    rig.rc.setVideoTransport('data-channel-vp9-444')
    await rig.rc.connect(AGENT_ID, 'VIEW | INPUT')

    const primaryReq = rig.sentOf('rc:session.request')[0]!
    expect(primaryReq.browser_caps).toEqual(
      expect.arrayContaining(['ext:dc-fec', 'ext:lossless-tiles', 'ext:frame-telemetry', 'ext:cursor-clip']),
    )

    rig.deliver({ t: 'rc:session.created', session_id: S1, agent_id: AGENT_ID, permissions: 'VIEW | INPUT' })
    rig.deliver({ t: 'rc:ready', session_id: S1 })
    await vi.advanceTimersByTimeAsync(10)
    rig.deliver({ t: 'rc:sdp.answer', session_id: S1, sdp: 'v=0\r\n' })
    await vi.advanceTimersByTimeAsync(10)

    const pc1 = rig.pc(0)
    const worker1 = FakeWorker.all[0]!
    expect(worker1.posted[0]!.msg).toMatchObject({
      type: 'init-canvas',
      chunkFraming: true,
      dcFec: true,
      losslessTiles: true,
      frameTelemetry: true,
      peerGen: 1,
    })

    const fakeCanvasEl = {
      transferControlToOffscreen: () => new FakeOffscreenCanvas(),
      getBoundingClientRect: () => ({ width: 1280, height: 720, left: 0, top: 0 }),
    } as unknown as HTMLCanvasElement
    rig.rc.vp9_444CanvasEl.value = fakeCanvasEl
    await vi.advanceTimersByTimeAsync(0)

    pc1.setState('connected')
    rig.chan(pc1, 'input').open()
    rig.chan(pc1, 'input-reliable').open()
    rig.chan(pc1, 'control').open()
    rig.chan(pc1, 'cursor').open()
    rig.chan(pc1, 'video-bytes').open()
    await vi.advanceTimersByTimeAsync(10)

    // Render frame 1 on visible surface.
    worker1.emit({ type: 'first-frame', width: 1920, height: 1080, surfaceVisible: true })
    expect(rig.rc.vp9_444FramesDecoded.value).toBe(1)
    expect(rig.rc.activePeerGen.value).toBe(1)

    // Stationary 0fps desktop for 15 seconds: clock echoes keep arriving on control DC -> ZERO escalation!
    const ctrl1 = rig.chan(pc1, 'control')
    ctrl1.sent.length = 0
    for (let s = 0; s < 15; s++) {
      ctrl1.emit(JSON.stringify({ t: 'rc:clock.echo', t0: Date.now() * 1000, agent_us: 1000 }))
      pc1.transportBytes += 64
      await vi.advanceTimersByTimeAsync(1000)
    }
    expect(rig.rc.recoveryTier.value).toBe(0)
    expect(ctrl1.sent.some((raw) => String(raw).includes('rc:keyframe'))).toBe(false)
    expect(pc1.restartIce).not.toHaveBeenCalled()
    expect(FakePc.all).toHaveLength(1)

    // Now simulate a genuine mid-session decode stall: worker reports decode-stall & transport drops quiet.
    worker1.emit({ type: 'decode-stall', gapMs: 1600, queue: 2, gated: false })
    await vi.advanceTimersByTimeAsync(4000) // ~4s > 2500ms -> Tier 1 (keyframe)
    expect(rig.rc.recoveryTier.value).toBe(1)
    expect(ctrl1.sent.some((raw) => String(raw).includes('rc:keyframe'))).toBe(true)

    await vi.advanceTimersByTimeAsync(3000) // ~7s > 5000ms -> Tier 2 (decoder-reset)
    expect(rig.rc.recoveryTier.value).toBe(2)
    expect(worker1.posted.some((p) => p.msg.type === 'reset-decoder')).toBe(true)

    await vi.advanceTimersByTimeAsync(3000) // ~10s > 8000ms -> Tier 3 (standby-handover directly, NEVER ice-restart!)
    expect(pc1.restartIce).not.toHaveBeenCalled()
    expect(rig.sentOf('rc:sdp.offer').some((m) => m.session_id === S1 && m.ice_restart === true)).toBe(false)
    expect(rig.rc.recoveryTier.value).toBe(3)
    expect(rig.rc.standbyHandoverActive.value).toBe(true)
    expect(FakePc.all).toHaveLength(2)

    const pc2 = rig.pc(1)
    const probeWorker = FakeWorker.all[1]!
    // Primary pc1 MUST still be live & untouched until standby completes ICE + first frame!
    expect(pc1.closed).toBe(false)
    expect(rig.rc.sessionId.value).toBe(S1)
    expect(rig.rc.activePeerGen.value).toBe(1)
    expect(rig.rc.vp9_444Active.value).toBe(true)

    // Wire standby signaling up to connected, BEFORE first frame -> MUST STILL NOT SWAP!
    const standbyReq = rig.sentOf('rc:session.request').find((m) => m.standby === true)
    expect(standbyReq).toMatchObject({ standby: true, continues_from: S1 })
    expect(standbyReq!.browser_caps).toEqual(
      expect.arrayContaining(['ext:dc-fec', 'ext:lossless-tiles', 'ext:frame-telemetry', 'ext:cursor-clip']),
    )
    rig.deliver({ t: 'rc:session.created', session_id: S2, agent_id: AGENT_ID })
    rig.deliver({ t: 'rc:ready', session_id: S2 })
    await vi.advanceTimersByTimeAsync(10)
    rig.deliver({ t: 'rc:sdp.answer', session_id: S2, sdp: 'v=0\r\n' })
    await vi.advanceTimersByTimeAsync(10)

    rig.chan(pc2, 'input').open()
    rig.chan(pc2, 'input-reliable').open()
    rig.chan(pc2, 'control').open()
    rig.chan(pc2, 'cursor').open()
    rig.chan(pc2, 'video-bytes').open()
    pc2.setState('connected')
    expect(rig.rc.sessionId.value).toBe(S1)
    expect(rig.rc.activePeerGen.value).toBe(1)

    // Input during warmup MUST still go to primary pc1!
    rig.rc.sendKey(0x04, true, 0)
    expect(rig.chan(pc1, 'input-reliable').sent).toHaveLength(1)
    expect(rig.chan(pc2, 'input-reliable').sent).toHaveLength(0)

    // Standby first-frame renders -> ATOMIC SWAP!
    const resetCountBeforeSwap = worker1.posted.filter((p) => p.msg.type === 'reset-decoder').length
    probeWorker.emit({ type: 'first-frame', width: 1920, height: 1080, surfaceVisible: false })

    expect(rig.rc.standbyHandoverActive.value).toBe(false)
    expect(rig.rc.sessionId.value).toBe(S2)
    expect(rig.rc.activePeerGen.value).toBe(2)
    expect(pc1.closed).toBe(true)
    expect(probeWorker.terminated).toBe(true)
    expect(rig.rc.vp9_444Active.value).toBe(true) // Zero black-screen canvas toggle!
    const resetsAfterSwap = worker1.posted.filter((p) => p.msg.type === 'reset-decoder')
    expect(resetsAfterSwap.length).toBe(resetCountBeforeSwap + 1)
    expect(resetsAfterSwap.at(-1)!.msg.peerGen).toBe(2)
    expect(rig.sentOf('rc:terminate').some((m) => m.session_id === S1)).toBe(true)

    // Subsequent input goes ONLY to pc2!
    rig.rc.sendKey(0x05, true, 0)
    expect(rig.chan(pc1, 'input-reliable').sent).toHaveLength(1)
    expect(rig.chan(pc2, 'input-reliable').sent).toHaveLength(1)

    // Late stale frames & error transitions from old peerGen=1 MUST be rejected cleanly!
    const worker1ChunksBefore = worker1.posted.filter((p) => p.msg.type === 'chunk').length
    rig.chan(pc1, 'video-bytes').emit(new Uint8Array([1, 2, 3, 4]).buffer)
    expect(worker1.posted.filter((p) => p.msg.type === 'chunk')).toHaveLength(worker1ChunksBefore)
    ctrl1.close()
    pc1.setState('failed')
    expect(rig.rc.phase.value).toBe('connected')
    expect(rig.rc.sessionId.value).toBe(S2)

    // Fresh standby chunks forward to live worker1 tagged with peerGen: 2.
    rig.chan(pc2, 'video-bytes').emit(new Uint8Array([9, 8, 7]).buffer)
    const lastChunk = worker1.posted.filter((p) => p.msg.type === 'chunk').at(-1)!
    expect(lastChunk.msg.peerGen).toBe(2)

    rig.rc.disconnect()
  })

  it('cursor:clip engages auto Pointer Lock on click and ignores cursor:pos warps while confined', async () => {
    const rig = makeRig({ input: ['mouse-rel', 'cursor-clip'] })
    await rig.rc.connect(AGENT_ID, 'VIEW | INPUT')
    rig.deliver({ t: 'rc:session.created', session_id: S1, agent_id: AGENT_ID, permissions: 'VIEW | INPUT' })
    rig.deliver({ t: 'rc:ready', session_id: S1 })
    await vi.advanceTimersByTimeAsync(10)
    rig.deliver({ t: 'rc:sdp.answer', session_id: S1, sdp: 'v=0\r\n' })
    await vi.advanceTimersByTimeAsync(10)

    const pc1 = rig.pc(0)
    pc1.setState('connected')
    rig.chan(pc1, 'control').open()
    rig.chan(pc1, 'input').open()
    rig.chan(pc1, 'cursor').open()
    await vi.advanceTimersByTimeAsync(10)

    const listeners = new Map<string, Array<(ev: unknown) => void>>()
    const docListeners = new Map<string, Array<(ev: unknown) => void>>()
    let lockedEl: unknown = null
    const requestPointerLock = vi.fn(async () => {
      lockedEl = surface
      Object.defineProperty(document, 'pointerLockElement', { configurable: true, get: () => lockedEl })
      for (const h of docListeners.get('pointerlockchange') ?? []) h({})
    })
    const exitPointerLock = vi.fn(() => {
      lockedEl = null
      Object.defineProperty(document, 'pointerLockElement', { configurable: true, get: () => lockedEl })
      for (const h of docListeners.get('pointerlockchange') ?? []) h({})
    })
    vi.spyOn(document, 'addEventListener').mockImplementation((t: string, h: unknown) => {
      const list = docListeners.get(t) ?? []
      list.push(h as (ev: unknown) => void)
      docListeners.set(t, list)
    })
    Object.defineProperty(document, 'exitPointerLock', { configurable: true, value: exitPointerLock })

    const surface = {
      addEventListener: (t: string, h: unknown) => {
        const list = listeners.get(t) ?? []
        list.push(h as (ev: unknown) => void)
        listeners.set(t, list)
      },
      removeEventListener: () => {},
      setPointerCapture: () => {},
      releasePointerCapture: () => {},
      querySelector: () => null,
      firstElementChild: null,
      getBoundingClientRect: () => ({ left: 0, top: 0, width: 1000, height: 1000 }),
      requestPointerLock,
      focus: () => {},
    } as unknown as HTMLElement

    rig.rc.setRelativeMouseAllowed(true)
    rig.rc.attachInput(surface)

    const cursorCh = rig.chan(pc1, 'cursor')
    cursorCh.emit(JSON.stringify({ t: 'cursor:clip', confined: true }))
    expect(rig.rc.hostCursorClipped.value).toBe(true)

    // Pointer down inside stage enters auto Pointer Lock!
    const onPointerDown = listeners.get('pointerdown')![0]!
    onPointerDown({
      pointerId: 1,
      pointerType: 'mouse',
      button: 0,
      clientX: 500,
      clientY: 500,
      preventDefault: () => {},
      target: { closest: () => null },
    })
    await vi.advanceTimersByTimeAsync(0)
    expect(requestPointerLock).toHaveBeenCalledTimes(1)
    expect(rig.rc.relativeMouse.value).toBe(true)
    expect(rig.rc.relativeMouseAuto.value).toBe(true)

    // Host center-warp cursor:pos MUST NOT drop pointer lock while confined!
    cursorCh.emit(JSON.stringify({ t: 'cursor:pos', id: 0, x: 0.5, y: 0.5 }))
    expect(exitPointerLock).not.toHaveBeenCalled()
    expect(rig.rc.relativeMouse.value).toBe(true)

    // Host releases clip -> exits auto relative lock cleanly!
    cursorCh.emit(JSON.stringify({ t: 'cursor:clip', confined: false }))
    expect(rig.rc.hostCursorClipped.value).toBe(false)
    expect(exitPointerLock).toHaveBeenCalledTimes(1)
    expect(rig.rc.relativeMouse.value).toBe(false)

    rig.rc.disconnect()
  })

  it('ignores cursor:clip when legacy agent does not advertise cursor-clip capability', async () => {
    const rig = makeRig({ input: ['mouse-rel'] })
    await rig.rc.connect(AGENT_ID, 'VIEW | INPUT')
    rig.deliver({ t: 'rc:session.created', session_id: S1, agent_id: AGENT_ID, permissions: 'VIEW | INPUT' })
    rig.deliver({ t: 'rc:ready', session_id: S1 })
    await vi.advanceTimersByTimeAsync(10)
    rig.deliver({ t: 'rc:sdp.answer', session_id: S1, sdp: 'v=0\r\n' })
    await vi.advanceTimersByTimeAsync(10)

    const pc1 = rig.pc(0)
    pc1.setState('connected')
    rig.chan(pc1, 'cursor').open()
    rig.chan(pc1, 'cursor').emit(JSON.stringify({ t: 'cursor:clip', confined: true }))
    expect(rig.rc.hostCursorClipped.value).toBe(false)

    rig.rc.disconnect()
  })

  it('RTP standby waits for verified decoded frames (not ontrack alone) and preserves audio, recording & privacy', async () => {
    class FakeMediaStream {
      constructor(readonly tracks: unknown[]) {}
      getTracks() {
        return this.tracks
      }
    }
    vi.stubGlobal('MediaStream', FakeMediaStream)

    const rig = makeRig({
      transports: ['webrtc'],
      rpc: ['privacy-mode'],
      audio: ['opus'],
    })
    rig.rc.setVideoTransport('webrtc')
    rig.rc.setAudioEnabled(true)
    await rig.rc.connect(AGENT_ID, 'VIEW | INPUT | CLIPBOARD | FILES | RECORD')

    const primaryReq = rig.sentOf('rc:session.request')[0]!
    expect(primaryReq.audio_enabled).toBe(true)
    expect(primaryReq.browser_caps).toContain('ext:cursor-clip')
    expect(String(primaryReq.permissions)).toContain('RECORD')
    expect(String(primaryReq.permissions)).toContain('PRIVACY')

    rig.deliver({
      t: 'rc:session.created',
      session_id: S1,
      agent_id: AGENT_ID,
      permissions: 'VIEW | INPUT | CLIPBOARD | FILES | RECORD | PRIVACY',
    })
    rig.deliver({ t: 'rc:ready', session_id: S1 })
    await vi.advanceTimersByTimeAsync(10)
    rig.deliver({ t: 'rc:sdp.answer', session_id: S1, sdp: 'v=0\r\n' })
    await vi.advanceTimersByTimeAsync(10)

    const pc1 = rig.pc(0)
    pc1.setState('connected')
    rig.chan(pc1, 'control').open()
    rig.chan(pc1, 'record').open()
    rig.chan(pc1, 'privacy').open()
    rig.chan(pc1, 'privacy').emit(JSON.stringify({ t: 'rc:privacy.state', on: true, host_muted: true }))
    expect(rig.rc.privacy.on.value).toBe(true)

    // Stall media so ladder launches RTP standby (no custom decoder -> skips decoder-reset straight to standby).
    await vi.advanceTimersByTimeAsync(10_000)
    expect(FakePc.all).toHaveLength(2)
    expect(pc1.restartIce).not.toHaveBeenCalled()

    const standbyReq = rig.sentOf('rc:session.request').find((m) => m.standby === true)!
    expect(standbyReq.audio_enabled).toBe(true)
    expect(standbyReq.browser_caps).toContain('ext:cursor-clip')
    expect(String(standbyReq.permissions)).toContain('RECORD')
    expect(String(standbyReq.permissions)).toContain('PRIVACY')

    const pc2 = rig.pc(1)
    rig.deliver({
      t: 'rc:session.created',
      session_id: S2,
      agent_id: AGENT_ID,
      permissions: 'VIEW | INPUT | CLIPBOARD | FILES | RECORD | PRIVACY',
    })
    // Standby rc:session.created MUST open record & privacy DCs BEFORE rc:ready creates SDP offer.
    expect(rig.chan(pc2, 'record')).toBeDefined()
    expect(rig.chan(pc2, 'privacy')).toBeDefined()

    rig.deliver({ t: 'rc:ready', session_id: S2 })
    await vi.advanceTimersByTimeAsync(10)
    rig.deliver({ t: 'rc:sdp.answer', session_id: S2, sdp: 'v=0\r\n' })
    await vi.advanceTimersByTimeAsync(10)

    const fakeVideoTrack = { kind: 'video', stop: vi.fn() } as unknown as MediaStreamTrack
    const fakeAudioTrack = { kind: 'audio', stop: vi.fn() } as unknown as MediaStreamTrack
    pc2.ontrack?.({ track: fakeAudioTrack })
    pc2.ontrack?.({ track: fakeVideoTrack })
    pc2.setState('connected')
    await vi.advanceTimersByTimeAsync(350)

    // ontrack alone with framesDecoded=0 MUST NOT promote standby!
    expect(rig.rc.sessionId.value).toBe(S1)
    expect(rig.rc.activePeerGen.value).toBe(1)

    // Once real decoded video output appears (framesDecoded > 0), standby promotes atomically!
    pc2.framesDecoded = 1
    await vi.advanceTimersByTimeAsync(200)
    expect(rig.rc.sessionId.value).toBe(S2)
    expect(rig.rc.activePeerGen.value).toBe(2)
    expect(rig.rc.recordGranted.value).toBe(true)
    expect(rig.rc.privacyGranted.value).toBe(true)

    rig.chan(pc2, 'record').open()
    rig.chan(pc2, 'privacy').open()
    expect(rig.chan(pc2, 'record').sent.some((m) => String(m).includes('rc:record.status'))).toBe(true)
    expect(rig.chan(pc2, 'privacy').sent.some((m) => String(m).includes('rc:privacy.set'))).toBe(true)

    rig.rc.disconnect()
  })

  it('prevents stranded downloads and split uploads across files DC standby handover (non-resumable and resumable)', async () => {
    // 1. Non-resumable: in-flight download & upload reject cleanly instead of stranding or splitting chunks.
    {
      const rig = makeRig({ files: [] })
      rig.rc.setVideoTransport('data-channel-vp9-444')
      await rig.rc.connect(AGENT_ID, 'VIEW | INPUT | FILES')
      rig.deliver({ t: 'rc:session.created', session_id: S1, agent_id: AGENT_ID, permissions: 'VIEW | INPUT | FILES' })
      rig.deliver({ t: 'rc:ready', session_id: S1 })
      await vi.advanceTimersByTimeAsync(10)
      rig.deliver({ t: 'rc:sdp.answer', session_id: S1, sdp: 'v=0\r\n' })
      await vi.advanceTimersByTimeAsync(10)

      const pc1 = rig.pc(0)
      const worker1 = FakeWorker.all[0]!
      rig.rc.vp9_444CanvasEl.value = {
        transferControlToOffscreen: () => new FakeOffscreenCanvas(),
        getBoundingClientRect: () => ({ width: 1280, height: 720, left: 0, top: 0 }),
      } as unknown as HTMLCanvasElement
      await vi.advanceTimersByTimeAsync(0)
      pc1.setState('connected')
      rig.chan(pc1, 'control').open()
      const files1 = rig.chan(pc1, 'files')
      files1.open()
      worker1.emit({ type: 'first-frame', width: 1280, height: 720, surfaceVisible: true })

      const dlPromise = rig.rc.downloadFile('/tmp/nonresumable.bin', 'nonresumable.bin')
      await vi.advanceTimersByTimeAsync(0)
      expect(files1.sent.some((m) => String(m).includes('files:get'))).toBe(true)

      // Trigger standby handover and commit pc2 while download is awaiting reply on pc1's files DC.
      await vi.advanceTimersByTimeAsync(1100)
      worker1.emit({ type: 'decode-stall', gapMs: 1600, queue: 2, gated: false })
      await vi.advanceTimersByTimeAsync(9500)
      expect(FakePc.all).toHaveLength(2)
      const pc2 = rig.pc(1)
      const probeWorker = FakeWorker.all[1]!
      rig.deliver({ t: 'rc:session.created', session_id: S2, agent_id: AGENT_ID })
      rig.deliver({ t: 'rc:ready', session_id: S2 })
      await vi.advanceTimersByTimeAsync(10)
      rig.deliver({ t: 'rc:sdp.answer', session_id: S2, sdp: 'v=0\r\n' })
      await vi.advanceTimersByTimeAsync(10)
      rig.chan(pc2, 'control').open()
      const files2 = rig.chan(pc2, 'files')
      files2.open()
      pc2.setState('connected')
      probeWorker.emit({ type: 'first-frame', width: 1280, height: 720, surfaceVisible: false })

      await expect(dlPromise).rejects.toThrow(/files channel closed/i)
      expect(files2.sent).toHaveLength(0)
      rig.rc.disconnect()
    }

    // 2. Resumable: mid-upload slice & mid-download seamlessly abort old DC and resume on new DC with zero split slices.
    {
      FakePc.all = []
      FakeWorker.all = []
      const rig = makeRig({ files: ['resume'] })
      rig.rc.setVideoTransport('data-channel-vp9-444')
      await rig.rc.connect(AGENT_ID, 'VIEW | INPUT | FILES')
      rig.deliver({ t: 'rc:session.created', session_id: S1, agent_id: AGENT_ID, permissions: 'VIEW | INPUT | FILES' })
      rig.deliver({ t: 'rc:ready', session_id: S1 })
      await vi.advanceTimersByTimeAsync(10)
      rig.deliver({ t: 'rc:sdp.answer', session_id: S1, sdp: 'v=0\r\n' })
      await vi.advanceTimersByTimeAsync(10)

      const pc1 = rig.pc(0)
      const worker1 = FakeWorker.all[0]!
      rig.rc.vp9_444CanvasEl.value = {
        transferControlToOffscreen: () => new FakeOffscreenCanvas(),
        getBoundingClientRect: () => ({ width: 1280, height: 720, left: 0, top: 0 }),
      } as unknown as HTMLCanvasElement
      await vi.advanceTimersByTimeAsync(0)
      pc1.setState('connected')
      rig.chan(pc1, 'control').open()
      const files1 = rig.chan(pc1, 'files')
      files1.open()
      worker1.emit({ type: 'first-frame', width: 1280, height: 720, surfaceVisible: true })

      // Create a file whose innerPump slice().arrayBuffer() pauses across handover promotion
      // (after initial SHA-256 hashing + files:begin on files1), while subsequent reads resolve normally.
      const payloadBytes = new Uint8Array(64).fill(0x5a)
      let releaseSlice!: (buf: ArrayBuffer) => void
      let pausedOnce = false
      const fakeFile = {
        name: 'split-test.bin',
        size: payloadBytes.byteLength,
        type: 'application/octet-stream',
        arrayBuffer: async () => payloadBytes.buffer.slice(0),
        slice: (start = 0, end = payloadBytes.byteLength) => {
          if (!pausedOnce && files1.sent.some((m) => String(m).includes('files:begin'))) {
            pausedOnce = true
            return {
              arrayBuffer: () => new Promise<ArrayBuffer>((res) => { releaseSlice = res }),
            }
          }
          return {
            arrayBuffer: async () => payloadBytes.slice(start, end).buffer,
          }
        },
      } as unknown as File

      const upPromise = rig.rc.uploadFile(fakeFile)
      // Flush SHA-256 microtasks until files:begin is sent on files1 and slice() is pending.
      for (let i = 0; i < 10 && !releaseSlice; i++) {
        await vi.advanceTimersByTimeAsync(5)
      }
      expect(files1.sent.some((m) => String(m).includes('files:begin'))).toBe(true)

      // Launch standby and promote pc2 BEFORE slice().arrayBuffer() resolves!
      await vi.advanceTimersByTimeAsync(1100)
      worker1.emit({ type: 'decode-stall', gapMs: 1600, queue: 2, gated: false })
      await vi.advanceTimersByTimeAsync(9500)
      expect(FakePc.all).toHaveLength(2)
      const pc2 = rig.pc(1)
      const probeWorker = FakeWorker.all[1]!
      rig.deliver({ t: 'rc:session.created', session_id: S2, agent_id: AGENT_ID })
      rig.deliver({ t: 'rc:ready', session_id: S2 })
      await vi.advanceTimersByTimeAsync(10)
      rig.deliver({ t: 'rc:sdp.answer', session_id: S2, sdp: 'v=0\r\n' })
      await vi.advanceTimersByTimeAsync(10)
      rig.chan(pc2, 'control').open()
      const files2 = rig.chan(pc2, 'files')
      files2.open()
      pc2.setState('connected')
      probeWorker.emit({ type: 'first-frame', width: 1280, height: 720, surfaceVisible: false })

      // Now resolve the stale slice from pc1 -> MUST NOT send binary data onto files2!
      releaseSlice(payloadBytes.buffer.slice(0))
      await vi.advanceTimersByTimeAsync(10)
      expect(files2.sent.some((m) => m instanceof ArrayBuffer)).toBe(false)

      // Advance retry backoff -> upload MUST send files:resume on files2 cleanly, NOT raw orphan bytes!
      await vi.advanceTimersByTimeAsync(500)
      const resumeFrameRaw = files2.sent.find((m) => typeof m === 'string' && m.includes('files:resume'))
      expect(resumeFrameRaw).toBeDefined()
      const resumeMsg = JSON.parse(String(resumeFrameRaw)) as { id: string }

      // Deliver files:resumed + files:complete on files2 -> upload succeeds cleanly!
      files2.emit(JSON.stringify({ t: 'files:resumed', id: resumeMsg.id, accepted_offset: 0 }))
      for (let i = 0; i < 10; i++) {
        await vi.advanceTimersByTimeAsync(5)
        if (files2.sent.some((m) => typeof m === 'string' && m.includes('files:end'))) break
      }
      expect(files2.sent.some((m) => typeof m === 'string' && m.includes('files:end'))).toBe(true)
      files2.emit(JSON.stringify({ t: 'files:complete', id: resumeMsg.id, path: '/tmp/split-test.bin', bytes: 64 }))

      await expect(upPromise).resolves.toEqual({ path: '/tmp/split-test.bin', bytes: 64 })
      rig.rc.disconnect()
    }
  })
})
