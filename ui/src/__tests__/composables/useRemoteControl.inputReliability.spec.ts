// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
/**
 * Focused regression tests for MeshHarbor v7.22 Track B & Track D:
 *  - Physical-key ownership map (`Ctrl+A` where `Ctrl` releases before `A` MUST emit KeyUp(0x04))
 *  - Repeated keydown (`ev.repeat`) while in `physicalKeys` never switches to `key_text`, and modifier repeats are dropped
 *  - `flushPendingCtrlV` uses `mods & 0x01` (Ctrl), NOT `0x02` (Shift)
 *  - Reliable channel routing (`mouse_press`, `mouse_release`, `sas`, `sendCtrlAltDel`) + monotonic `seq`
 *  - Held-key heartbeat snapshot at 500 ms cadence + final `held_keys: []` on release
 *  - Browser-chrome shortcut guard when `!pointerInside`
 *  - Hardware Bluetooth keyboard on `.mobile-keyboard-capture` does not double-fire
 *  - Reconnect grace (8000 ms), immediate `iceConnectionState === 'failed'`, and `RC_SIGNALING_TIMEOUT_MS` after `offer_sent`
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { ref } from 'vue'
import { createPinia, setActivePinia } from 'pinia'

vi.mock('@/api/client', () => ({ api: { get: vi.fn(async () => ({ ice_servers: [] })) } }))

import {
  RC_PC_DISCONNECTED_GRACE_MS,
  RC_SIGNALING_TIMEOUT_MS,
  useRemoteControl,
} from '@/composables/useRemoteControl'
import type { Agent, AgentOs } from '@/stores/agents'
import { useWsStore } from '@/stores/ws'

const AGENT_ID = '69f0000000000000000000e1'
const TENANT_ID = '69f0000000000000000000a1'
const SESSION_ID = '69f0000000000000000000f2'

class FakeChannel {
  readyState: 'connecting' | 'open' | 'closed' = 'connecting'
  binaryType = 'blob'
  onopen: (() => void) | null = null
  onclose: (() => void) | null = null
  onmessage: ((ev: { data: unknown }) => void) | null = null
  sent: string[] = []
  constructor(readonly label: string) {}
  send(d: unknown) {
    this.sent.push(String(d))
  }
  open() {
    this.readyState = 'open'
    this.onopen?.()
  }
  close() {
    this.readyState = 'closed'
    this.onclose?.()
  }
  addEventListener() {}
  removeEventListener() {}
}

class FakePc {
  static all: FakePc[] = []
  static offerDelayMs = 0
  connectionState = 'new'
  iceConnectionState = 'new'
  channels: FakeChannel[] = []
  onconnectionstatechange: (() => void) | null = null
  oniceconnectionstatechange: (() => void) | null = null
  ontrack: unknown = null
  onicecandidate: ((ev: { candidate: unknown }) => void) | null = null
  constructor(public config: unknown) {
    FakePc.all.push(this)
  }
  createDataChannel(label: string) {
    const c = new FakeChannel(label)
    this.channels.push(c)
    return c
  }
  addTransceiver() { return {} }
  getConfiguration() { return this.config }
  setConfiguration(c: unknown) { this.config = c }
  async getStats() { return new Map() }
  async createOffer() {
    if (FakePc.offerDelayMs > 0) {
      await new Promise((r) => setTimeout(r, FakePc.offerDelayMs))
    }
    return { type: 'offer', sdp: 'v=0\r\n' }
  }
  async setLocalDescription() {}
  async setRemoteDescription() {}
  async addIceCandidate() {}
  close() { this.connectionState = 'closed' }
  addEventListener() {}
  removeEventListener() {}
  getReceivers() { return [] }
  getTransceivers() { return [] }
  getSenders() { return [] }
}

function makeAgent(os: AgentOs = 'windows', inputCaps: string[] = ['mouse-rel', 'sas']): Agent {
  return {
    id: AGENT_ID,
    tenant_id: TENANT_ID,
    name: `host-${os}`,
    os,
    is_online: true,
    status: 'online',
    agent_version: '7.22.0',
    capabilities: {
      hw_encoders: [],
      codecs: ['h264'],
      input: inputCaps,
      has_input_permission: true,
      supports_clipboard: true,
      supports_file_transfer: true,
      max_simultaneous_sessions: 1,
    },
  } as unknown as Agent
}

async function setupConnectedRig(opts: {
  os?: AgentOs
  inputCaps?: string[]
  openReliable?: boolean
  displayMatchEnabled?: () => boolean
} = {}) {
  setActivePinia(createPinia())
  const ws = useWsStore()
  const handlers = new Map<string, Set<(m: Record<string, unknown>) => void>>()
  ws.sendRaw = vi.fn()
  ws.onRcMessage = (t: string, h: (m: Record<string, unknown>) => void) => {
    let s = handlers.get(t)
    if (!s) {
      s = new Set()
      handlers.set(t, s)
    }
    s.add(h)
    return () => { handlers.get(t)?.delete(h) }
  }
  ws.forceRedial = vi.fn()
  ws.setTenantAffinity = vi.fn()
  ws.getDialedTid = () => TENANT_ID
  ws.status = 'connected'

  const agentRef = ref<Agent | null>(makeAgent(opts.os ?? 'windows', opts.inputCaps ?? ['mouse-rel', 'sas']))
  const rc = useRemoteControl(agentRef, {
    userId: () => null,
    displayMatchEnabled: opts.displayMatchEnabled,
  })
  const deliver = (m: Record<string, unknown>) => {
    for (const h of [...(handlers.get(String(m.t)) ?? [])]) h(m)
  }

  const p = rc.connect(AGENT_ID, 'VIEW | INPUT | CLIPBOARD')
  await vi.advanceTimersByTimeAsync(10)
  await p

  deliver({
    t: 'rc:session.created',
    session_id: SESSION_ID,
    agent_id: AGENT_ID,
    permissions: 'VIEW | INPUT | CLIPBOARD',
  })
  const pc = FakePc.all.at(-1)!
  const inputCh = pc.channels.find((c) => c.label === 'input')!
  const reliableCh = pc.channels.find((c) => c.label === 'input-reliable')!
  const controlCh = pc.channels.find((c) => c.label === 'control')!
  inputCh.open()
  if (opts.openReliable !== false) reliableCh.open()
  controlCh.open()
  pc.connectionState = 'connected'
  pc.onconnectionstatechange?.()

  const surface = document.createElement('div')
  document.body.appendChild(surface)
  const detach = rc.attachInput(surface)
  // Mark pointer inside the viewer surface.
  surface.dispatchEvent(new Event('pointerenter'))

  const parsedReliable = () => reliableCh.sent.map((raw) => JSON.parse(raw) as Record<string, unknown>)
  const parsedUnreliable = () => inputCh.sent.map((raw) => JSON.parse(raw) as Record<string, unknown>)
  const parsedControl = () => controlCh.sent.map((raw) => JSON.parse(raw) as Record<string, unknown>)

  return {
    rc,
    pc,
    ws,
    deliver,
    surface,
    inputCh,
    reliableCh,
    controlCh,
    parsedReliable,
    parsedUnreliable,
    parsedControl,
    cleanup() {
      detach()
      rc.disconnect()
      surface.remove()
    },
  }
}

function dispatchKey(
  target: EventTarget,
  type: 'keydown' | 'keyup',
  init: KeyboardEventInit,
): KeyboardEvent {
  const ev = new KeyboardEvent(type, { bubbles: true, cancelable: true, ...init })
  target.dispatchEvent(ev)
  return ev
}

describe('v7.22 Web/Desktop Input Reliability & Reconnect', () => {
  const origPc = globalThis.RTCPeerConnection

  beforeEach(() => {
    FakePc.all = []
    FakePc.offerDelayMs = 0
    vi.useFakeTimers()
    ;(globalThis as unknown as { RTCPeerConnection: unknown }).RTCPeerConnection = FakePc
  })

  afterEach(() => {
    vi.useRealTimers()
    ;(globalThis as unknown as { RTCPeerConnection: unknown }).RTCPeerConnection = origPc
  })

  it('Ctrl+A where Ctrl is released before A MUST emit KeyUp(0x04) and never drop it', async () => {
    const rig = await setupConnectedRig()
    try {
      dispatchKey(window, 'keydown', { code: 'ControlLeft', key: 'Control', ctrlKey: true })
      dispatchKey(window, 'keydown', { code: 'KeyA', key: 'a', ctrlKey: true })
      // Release Ctrl BEFORE releasing A.
      dispatchKey(window, 'keyup', { code: 'ControlLeft', key: 'Control', ctrlKey: false })
      // Now A releases with ctrlKey=false (printable single char). Must STILL emit KeyUp(0x04)!
      dispatchKey(window, 'keyup', { code: 'KeyA', key: 'a', ctrlKey: false })

      const msgs = rig.parsedReliable()
      expect(msgs.map((m) => ({ t: m.t, code: m.code, down: m.down }))).toEqual([
        { t: 'key', code: 0xe0, down: true },
        { t: 'key', code: 0x04, down: true },
        { t: 'key', code: 0xe0, down: false },
        { t: 'key', code: 0x04, down: false },
      ])
      // Monotonic non-zero u32 `seq` attached to every message.
      expect(msgs.map((m) => m.seq)).toEqual([1, 2, 3, 4])
      expect(rig.parsedUnreliable()).toEqual([])
    } finally {
      rig.cleanup()
    }
  })

  it('repeated keydown while key is in physicalKeys never switches to key_text, and modifier repeats are dropped', async () => {
    const rig = await setupConnectedRig()
    try {
      dispatchKey(window, 'keydown', { code: 'ControlLeft', key: 'Control', ctrlKey: true })
      // Modifier auto-repeat MUST be dropped.
      dispatchKey(window, 'keydown', { code: 'ControlLeft', key: 'Control', ctrlKey: true, repeat: true })
      dispatchKey(window, 'keydown', { code: 'KeyA', key: 'a', ctrlKey: true })
      // Release Ctrl while A stays physically held.
      dispatchKey(window, 'keyup', { code: 'ControlLeft', key: 'Control', ctrlKey: false })
      // Repeated KeyA with ctrlKey=false MUST stay HID key (0x04), NEVER emit key_text!
      dispatchKey(window, 'keydown', { code: 'KeyA', key: 'a', ctrlKey: false, repeat: true })
      dispatchKey(window, 'keyup', { code: 'KeyA', key: 'a', ctrlKey: false })

      const msgs = rig.parsedReliable()
      expect(msgs.some((m) => m.t === 'key_text')).toBe(false)
      expect(msgs.map((m) => ({ t: m.t, code: m.code, down: m.down }))).toEqual([
        { t: 'key', code: 0xe0, down: true },
        { t: 'key', code: 0x04, down: true },
        { t: 'key', code: 0xe0, down: false },
        { t: 'key', code: 0x04, down: true },
        { t: 'key', code: 0x04, down: false },
      ])
    } finally {
      rig.cleanup()
    }
  })

  it('flushPendingCtrlV uses mods=0x01 (Ctrl), not 0x02 (Shift), and brackets when Ctrl already released', async () => {
    const rig = await setupConnectedRig({ os: 'windows' })
    try {
      // Press Ctrl, press Ctrl+V (deferred by viewer), release Ctrl before 50ms paste fallback fires.
      dispatchKey(window, 'keydown', { code: 'ControlLeft', key: 'Control', ctrlKey: true })
      dispatchKey(window, 'keydown', { code: 'KeyV', key: 'v', ctrlKey: true })
      dispatchKey(window, 'keyup', { code: 'ControlLeft', key: 'Control', ctrlKey: false })
      dispatchKey(window, 'keyup', { code: 'KeyV', key: 'v', ctrlKey: false })

      // Before 50ms fallback: only ControlLeft down + up sent (no stray V up).
      expect(rig.parsedReliable().map((m) => ({ code: m.code, down: m.down }))).toEqual([
        { code: 0xe0, down: true },
        { code: 0xe0, down: false },
      ])

      // Advance past 50ms deferral timeout -> flushPendingCtrlV MUST bracket KeyV with ControlLeft (0xe0)!
      await vi.advanceTimersByTimeAsync(60)
      expect(rig.parsedReliable().slice(2).map((m) => ({ t: m.t, code: m.code, down: m.down, mods: m.mods }))).toEqual([
        { t: 'key', code: 0xe0, down: true, mods: 0x01 },
        { t: 'key', code: 0x19, down: true, mods: 0x01 },
        { t: 'key', code: 0x19, down: false, mods: 0x01 },
        { t: 'key', code: 0xe0, down: false, mods: 0 },
      ])
    } finally {
      rig.cleanup()
    }
  })

  it('routes sendCtrlAltDel (sas & key fallback) over input-reliable with monotonic seq', async () => {
    const rig = await setupConnectedRig({ inputCaps: ['sas'] })
    try {
      rig.rc.sendCtrlAltDel()
      expect(rig.parsedReliable()).toEqual([{ t: 'sas', seq: 1 }])
      expect(rig.parsedUnreliable()).toEqual([])
    } finally {
      rig.cleanup()
    }
  })

  it('sends held_keys heartbeat every 500 ms while held and a final held_keys: [] on release (silent when idle)', async () => {
    const rig = await setupConnectedRig()
    try {
      // Idle for 2 seconds -> zero heartbeats sent.
      await vi.advanceTimersByTimeAsync(2000)
      expect(rig.parsedReliable()).toEqual([])

      dispatchKey(window, 'keydown', { code: 'ControlLeft', key: 'Control', ctrlKey: true })
      dispatchKey(window, 'keydown', { code: 'KeyA', key: 'a', ctrlKey: true })
      await vi.advanceTimersByTimeAsync(520)

      const hbs = rig.parsedReliable().filter((m) => m.t === 'heartbeat')
      expect(hbs).toHaveLength(1)
      expect(hbs[0]).toMatchObject({ t: 'heartbeat', held_keys: [0xe0, 0x04] })

      // Release all keys -> sends one final empty held_keys snapshot and stops ticking.
      dispatchKey(window, 'keyup', { code: 'KeyA', key: 'a', ctrlKey: true })
      dispatchKey(window, 'keyup', { code: 'ControlLeft', key: 'Control', ctrlKey: false })

      const allHbs = rig.parsedReliable().filter((m) => m.t === 'heartbeat')
      expect(allHbs).toHaveLength(2)
      expect(allHbs[1]).toMatchObject({ t: 'heartbeat', held_keys: [] })

      await vi.advanceTimersByTimeAsync(2000)
      expect(rig.parsedReliable().filter((m) => m.t === 'heartbeat')).toHaveLength(2)
    } finally {
      rig.cleanup()
    }
  })

  it('guards browser-chrome focus-steal shortcuts when !pointerInside and releases held modifiers', async () => {
    const rig = await setupConnectedRig()
    try {
      rig.surface.dispatchEvent(new Event('pointerleave'))
      dispatchKey(window, 'keydown', { code: 'ControlLeft', key: 'Control', ctrlKey: true })
      const ev = dispatchKey(window, 'keydown', { code: 'KeyL', key: 'l', ctrlKey: true })
      expect(ev.defaultPrevented).toBe(false)
      // Held Ctrl was released and KeyL was NOT forwarded to host.
      expect(rig.parsedReliable().map((m) => ({ code: m.code, down: m.down }))).toEqual([
        { code: 0xe0, down: true },
        { code: 0xe0, down: false },
      ])
    } finally {
      rig.cleanup()
    }
  })

  it('increments inputReleaseEpoch and releases held keys when inputReliable closes', async () => {
    const rig = await setupConnectedRig()
    try {
      const beforeEpoch = rig.rc.inputReleaseEpoch.value
      dispatchKey(window, 'keydown', { code: 'ControlLeft', key: 'Control', ctrlKey: true })
      rig.reliableCh.close()
      expect(rig.rc.inputReleaseEpoch.value).toBeGreaterThan(beforeEpoch)
      // Fallback release went over still-open `input` channel.
      expect(rig.parsedUnreliable().map((m) => ({ t: m.t, code: m.code, down: m.down }))).toEqual([
        { t: 'key', code: 0xe0, down: false },
      ])
    } finally {
      rig.cleanup()
    }
  })

  it('coordinates with .mobile-keyboard-capture so Bluetooth Tab fires once (preventDefault + stopPropagation)', async () => {
    const rig = await setupConnectedRig()
    const ta = document.createElement('textarea')
    ta.className = 'mobile-keyboard-capture'
    document.body.appendChild(ta)
    const taListener = vi.fn()
    ta.addEventListener('keydown', taListener)
    try {
      const ev = dispatchKey(ta, 'keydown', { code: 'Tab', key: 'Tab' })
      expect(ev.defaultPrevented).toBe(true)
      expect(taListener).not.toHaveBeenCalled()
      expect(rig.parsedReliable().map((m) => ({ t: m.t, code: m.code, down: m.down }))).toEqual([
        { t: 'key', code: 0x2b, down: true },
      ])
    } finally {
      ta.remove()
      rig.cleanup()
    }
  })

  it('uses 8s disconnected grace, tears down immediately on iceConnectionState=failed, and starts signaling timeout after offer_sent', async () => {
    expect(RC_PC_DISCONNECTED_GRACE_MS).toBe(8000)

    // 1. Signaling timeout starts AFTER offer_sent (slow createOffer does not consume the negotiating budget).
    FakePc.offerDelayMs = 4000
    setActivePinia(createPinia())
    const ws = useWsStore()
    const handlers = new Map<string, Set<(m: Record<string, unknown>) => void>>()
    ws.sendRaw = vi.fn()
    ws.onRcMessage = (t: string, h: (m: Record<string, unknown>) => void) => {
      let s = handlers.get(t)
      if (!s) {
        s = new Set()
        handlers.set(t, s)
      }
      s.add(h)
      return () => { handlers.get(t)?.delete(h) }
    }
    ws.forceRedial = vi.fn()
    ws.setTenantAffinity = vi.fn()
    ws.getDialedTid = () => TENANT_ID
    ws.status = 'connected'

    const rc = useRemoteControl(ref<Agent | null>(makeAgent()), { userId: () => null })
    const deliver = (m: Record<string, unknown>) => {
      for (const h of [...(handlers.get(String(m.t)) ?? [])]) h(m)
    }

    const cp = rc.connect(AGENT_ID, 'VIEW | INPUT')
    await vi.advanceTimersByTimeAsync(10)
    await cp
    deliver({ t: 'rc:session.created', session_id: SESSION_ID, agent_id: AGENT_ID, permissions: 'VIEW | INPUT' })
    deliver({ t: 'rc:ready', session_id: SESSION_ID })

    // 4 s createOffer finishes -> offer_sent at t=4000.
    await vi.advanceTimersByTimeAsync(4000)
    expect(rc.phase.value).toBe('negotiating')
    // At t = offer_sent + (RC_SIGNALING_TIMEOUT_MS - 1000), must STILL be negotiating!
    await vi.advanceTimersByTimeAsync(RC_SIGNALING_TIMEOUT_MS - 1000)
    expect(rc.phase.value).toBe('negotiating')
    // At t = offer_sent + RC_SIGNALING_TIMEOUT_MS + 100, timeout fires and advances to reconnecting.
    await vi.advanceTimersByTimeAsync(1100)
    expect(rc.phase.value).toBe('reconnecting')
    rc.disconnect()

    // 2. Immediate reconnect on iceConnectionState === 'failed' even while inside the 8 s disconnected grace window.
    FakePc.offerDelayMs = 0
    const rig = await setupConnectedRig()
    try {
      rig.pc.connectionState = 'disconnected'
      rig.pc.onconnectionstatechange?.()
      await vi.advanceTimersByTimeAsync(5000) // < 8000ms grace -> still connected!
      expect(rig.rc.phase.value).toBe('connected')

      rig.pc.iceConnectionState = 'failed'
      rig.pc.oniceconnectionstatechange?.()
      expect(rig.rc.phase.value).toBe('reconnecting')
    } finally {
      rig.cleanup()
    }
  })

  it('P0 #1: queues stateful mouse_press while input-reliable is connecting and flushes mouse_press -> mouse_release in order without spilling onto input', async () => {
    const rig = await setupConnectedRig({ openReliable: false })
    try {
      rig.rc.setRelativeMouseAllowed(true)
      expect(rig.reliableCh.readyState).toBe('connecting')
      expect(rig.inputCh.readyState).toBe('open')

      // Press while `input-reliable` is still connecting — MUST NOT spill onto unordered `input`.
      rig.rc.touchControlsSink.button('left', true)
      expect(rig.parsedUnreliable()).toEqual([])
      expect(rig.parsedReliable()).toEqual([])

      // Now `input-reliable` opens, and release arrives right after -> exact press -> release order.
      rig.reliableCh.open()
      rig.rc.touchControlsSink.button('left', false)

      expect(rig.parsedUnreliable()).toEqual([])
      expect(rig.parsedReliable().map((m) => ({ t: m.t, btn: m.btn, seq: m.seq }))).toEqual([
        { t: 'mouse_press', btn: 'left', seq: 1 },
        { t: 'mouse_release', btn: 'left', seq: 2 },
      ])
    } finally {
      rig.cleanup()
    }
  })

  it('P0 #1b: bounded pendingReliableInput FIFO (64) drops oldest non-release when full and preserves releases', async () => {
    const rig = await setupConnectedRig({ openReliable: false })
    try {
      // Fill with 63 key downs + 1 key release + 5 more key downs -> release MUST survive.
      for (let i = 0; i < 63; i++) rig.rc.sendKey(0x04 + (i % 20), true, 0)
      rig.rc.sendKey(0x04, false, 0)
      for (let i = 0; i < 5; i++) rig.rc.sendKey(0x18 + i, true, 0)

      expect(rig.parsedUnreliable()).toEqual([])
      expect(rig.parsedReliable()).toEqual([])

      rig.reliableCh.open()
      const flushed = rig.parsedReliable()
      expect(flushed).toHaveLength(64)
      expect(flushed.some((m) => m.t === 'key' && m.code === 0x04 && m.down === false)).toBe(true)
    } finally {
      rig.cleanup()
    }
  })

  it('P0 #2: synthesizes KeyUp on macOS when Cmd (MetaLeft) releases after AppKit suppresses KeyA keyup, and clears heartbeat', async () => {
    const platformSpy = vi.spyOn(navigator, 'platform', 'get').mockReturnValue('MacIntel')
    const rig = await setupConnectedRig({ os: 'macos' })
    try {
      dispatchKey(window, 'keydown', { code: 'MetaLeft', key: 'Meta', metaKey: true })
      dispatchKey(window, 'keydown', { code: 'KeyA', key: 'a', metaKey: true })
      // Let one heartbeat fire while held to prove 0x04 was actively tracked.
      await vi.advanceTimersByTimeAsync(520)
      const beforeHbs = rig.parsedReliable().filter((m) => m.t === 'heartbeat')
      expect(beforeHbs).toHaveLength(1)
      expect(beforeHbs[0]).toMatchObject({ t: 'heartbeat', held_keys: [0xe3, 0x04] })

      // macOS swallows keyup(KeyA); only keyup(MetaLeft) fires!
      dispatchKey(window, 'keyup', { code: 'MetaLeft', key: 'Meta', metaKey: false })

      const keyMsgs = rig.parsedReliable().filter((m) => m.t === 'key')
      expect(keyMsgs.map((m) => ({ code: m.code, down: m.down }))).toEqual([
        { code: 0xe3, down: true },
        { code: 0x04, down: true },
        { code: 0xe3, down: false },
        { code: 0x04, down: false },
      ])

      // Final empty heartbeat was emitted and no further heartbeats assert 0x04.
      const afterHbs = rig.parsedReliable().filter((m) => m.t === 'heartbeat')
      expect(afterHbs.at(-1)).toMatchObject({ t: 'heartbeat', held_keys: [] })
      await vi.advanceTimersByTimeAsync(1500)
      expect(rig.parsedReliable().filter((m) => m.t === 'heartbeat')).toHaveLength(afterHbs.length)
    } finally {
      platformSpy.mockRestore()
      rig.cleanup()
    }
  })

  it('P1 #17: physical Ctrl held + virtual MobileKeyboard Ctrl+Tab does NOT emit premature KeyUp(0xe0)', async () => {
    const rig = await setupConnectedRig({ os: 'windows' })
    try {
      // Hold physical ControlLeft.
      dispatchKey(window, 'keydown', { code: 'ControlLeft', key: 'Control', ctrlKey: true })

      // MobileKeyboard sticky Ctrl+Tab calls rc.sendKey(0xe0, true) -> Tab down/up -> rc.sendKey(0xe0, false).
      rig.rc.sendKey(0xe0, true, 0x01)
      rig.rc.sendKey(0x2b, true, 0x01)
      rig.rc.sendKey(0x2b, false, 0x01)
      rig.rc.sendKey(0xe0, false, 0x00)

      // No redundant KeyDown(0xe0) and NO premature KeyUp(0xe0) while physical Ctrl is still held!
      expect(rig.parsedReliable().map((m) => ({ t: m.t, code: m.code, down: m.down }))).toEqual([
        { t: 'key', code: 0xe0, down: true },
        { t: 'key', code: 0x2b, down: true },
        { t: 'key', code: 0x2b, down: false },
      ])

      // Releasing physical ControlLeft finally emits KeyUp(0xe0).
      dispatchKey(window, 'keyup', { code: 'ControlLeft', key: 'Control', ctrlKey: false })
      expect(rig.parsedReliable().at(-1)).toMatchObject({ t: 'key', code: 0xe0, down: false })
    } finally {
      rig.cleanup()
    }
  })

  it('P1 #18a: AltGr+V is NOT intercepted as clipboard paste and emits layout text instead', async () => {
    const rig = await setupConnectedRig({ os: 'windows' })
    try {
      const ev = new KeyboardEvent('keydown', {
        bubbles: true,
        cancelable: true,
        code: 'KeyV',
        key: '@',
        ctrlKey: true,
        altKey: true,
      })
      vi.spyOn(ev, 'getModifierState').mockImplementation((k: string) => k === 'AltGraph')
      window.dispatchEvent(ev)

      // Emitted immediately as key_text '@' (not deferred as Ctrl+V).
      expect(rig.parsedReliable().map((m) => ({ t: m.t, text: m.text }))).toEqual([
        { t: 'key_text', text: '@' },
      ])

      // Even after 60 ms paste timer window, NO KeyV HID paste is flushed.
      await vi.advanceTimersByTimeAsync(60)
      expect(rig.parsedReliable()).toHaveLength(1)
    } finally {
      rig.cleanup()
    }
  })

  it('P1 #18b: deferred Ctrl+Shift+V restores BOTH Ctrl (0xe0) and Shift (0xe1) if released before flush', async () => {
    const rig = await setupConnectedRig({ os: 'windows' })
    try {
      dispatchKey(window, 'keydown', { code: 'ControlLeft', key: 'Control', ctrlKey: true })
      dispatchKey(window, 'keydown', { code: 'ShiftLeft', key: 'Shift', ctrlKey: true, shiftKey: true })
      dispatchKey(window, 'keydown', { code: 'KeyV', key: 'V', ctrlKey: true, shiftKey: true })
      // Release both modifiers before the 50 ms paste deferral flushes.
      dispatchKey(window, 'keyup', { code: 'ShiftLeft', key: 'Shift', ctrlKey: true, shiftKey: false })
      dispatchKey(window, 'keyup', { code: 'ControlLeft', key: 'Control', ctrlKey: false, shiftKey: false })
      dispatchKey(window, 'keyup', { code: 'KeyV', key: 'v', ctrlKey: false, shiftKey: false })

      const beforeFlush = rig.parsedReliable().length
      expect(rig.parsedReliable().map((m) => ({ code: m.code, down: m.down }))).toEqual([
        { code: 0xe0, down: true },
        { code: 0xe1, down: true },
        { code: 0xe1, down: false },
        { code: 0xe0, down: false },
      ])

      await vi.advanceTimersByTimeAsync(60)
      expect(
        rig.parsedReliable().slice(beforeFlush).map((m) => ({ t: m.t, code: m.code, down: m.down, mods: m.mods })),
      ).toEqual([
        { t: 'key', code: 0xe0, down: true, mods: 0x03 },
        { t: 'key', code: 0xe1, down: true, mods: 0x03 },
        { t: 'key', code: 0x19, down: true, mods: 0x03 },
        { t: 'key', code: 0x19, down: false, mods: 0x03 },
        { t: 'key', code: 0xe1, down: false, mods: 0 },
        { t: 'key', code: 0xe0, down: false, mods: 0 },
      ])

      // Partial release: Shift released before flush while Ctrl stays held -> restore ONLY Shift (0xe1)!
      dispatchKey(window, 'keydown', { code: 'ControlLeft', key: 'Control', ctrlKey: true })
      dispatchKey(window, 'keydown', { code: 'ShiftLeft', key: 'Shift', ctrlKey: true, shiftKey: true })
      dispatchKey(window, 'keydown', { code: 'KeyV', key: 'V', ctrlKey: true, shiftKey: true })
      dispatchKey(window, 'keyup', { code: 'ShiftLeft', key: 'Shift', ctrlKey: true, shiftKey: false })
      const beforePartialFlush = rig.parsedReliable().length
      await vi.advanceTimersByTimeAsync(60)
      expect(
        rig.parsedReliable().slice(beforePartialFlush).map((m) => ({ t: m.t, code: m.code, down: m.down })),
      ).toEqual([
        { t: 'key', code: 0xe1, down: true },
        { t: 'key', code: 0x19, down: true },
        { t: 'key', code: 0x19, down: false },
        { t: 'key', code: 0xe1, down: false },
      ])
    } finally {
      rig.cleanup()
    }
  })

  it('P1 #20: Display Match suppresses competing Fit initial_resolution and control-DC open sends while keeping refusal fallback', async () => {
    setActivePinia(createPinia())
    const ws = useWsStore()
    const handlers = new Map<string, Set<(m: Record<string, unknown>) => void>>()
    const sentWs: Record<string, unknown>[] = []
    ws.sendRaw = vi.fn((m: unknown) => {
      sentWs.push(m as Record<string, unknown>)
    })
    ws.onRcMessage = (t: string, h: (m: Record<string, unknown>) => void) => {
      let s = handlers.get(t)
      if (!s) {
        s = new Set()
        handlers.set(t, s)
      }
      s.add(h)
      return () => { handlers.get(t)?.delete(h) }
    }
    ws.forceRedial = vi.fn()
    ws.setTenantAffinity = vi.fn()
    ws.getDialedTid = () => TENANT_ID
    ws.status = 'connected'

    const displayMatchOn = ref(true)
    const agentRef = ref<Agent | null>(makeAgent('windows'))
    const rc = useRemoteControl(agentRef, {
      userId: () => null,
      displayMatchEnabled: () => displayMatchOn.value && !rc.displayMatchState.value?.refused,
    })
    const deliver = (m: Record<string, unknown>) => {
      for (const h of [...(handlers.get(String(m.t)) ?? [])]) h(m)
    }

    // Seed Fit dimensions before connect (simulating stored/measured stage dims).
    rc.setFitDimensions(1600, 900)
    expect(rc.resolution.value).toEqual({ mode: 'fit', width: 1600, height: 900 })

    const cp = rc.connect(AGENT_ID, 'VIEW | INPUT')
    await vi.advanceTimersByTimeAsync(10)
    await cp

    // 1. rc:session.request MUST NOT carry initial_resolution when Display Match is active.
    const req = sentWs.find((m) => m.t === 'rc:session.request')!
    expect(req).toBeDefined()
    expect(req.initial_resolution).toBeUndefined()

    deliver({
      t: 'rc:session.created',
      session_id: SESSION_ID,
      agent_id: AGENT_ID,
      permissions: 'VIEW | INPUT',
    })
    const pc = FakePc.all.at(-1)!
    const controlCh = pc.channels.find((c) => c.label === 'control')!
    controlCh.open()

    // 2. controlCh.onopen MUST NOT send competing rc:resolution (fit) while Display Match is active.
    const sentOnOpen = controlCh.sent.map((raw) => JSON.parse(raw) as Record<string, unknown>)
    expect(sentOnOpen.some((m) => m.t === 'rc:resolution')).toBe(false)

    // 3. When host refuses Display Match, fallback setFitDimensions(..., true) DOES send Fit.
    controlCh.onmessage?.({
      data: JSON.stringify({ t: 'rc:display-match.state', on: false, refused: 'attended' }),
    })
    expect(rc.displayMatchState.value?.refused).toBe('attended')
    rc.setFitDimensions(1600, 900, null, null, true)
    const sentAfterRefusal = controlCh.sent.map((raw) => JSON.parse(raw) as Record<string, unknown>)
    expect(sentAfterRefusal).toContainEqual({
      t: 'rc:resolution',
      mode: 'fit',
      width: 1600,
      height: 900,
    })
    rc.disconnect()
  })
})
