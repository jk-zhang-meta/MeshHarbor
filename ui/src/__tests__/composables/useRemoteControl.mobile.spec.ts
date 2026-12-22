// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { ref } from 'vue'
import { createPinia, setActivePinia } from 'pinia'

vi.mock('@/api/client', () => ({ api: { get: vi.fn(async () => ({ ice_servers: [] })) } }))

import { ANDROID_NAV_KEYS, useRemoteControl } from '@/composables/useRemoteControl'
import type { Agent, AgentOs } from '@/stores/agents'
import { useWsStore } from '@/stores/ws'

const AGENT_ID = '69f0000000000000000000c4'
const TENANT_ID = '69f0000000000000000000a1'
const SESSION_ID = '69f0000000000000000000d9'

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
  connectionState = 'new'
  channels: FakeChannel[] = []
  onconnectionstatechange: (() => void) | null = null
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
  async createOffer() { return { type: 'offer', sdp: 'v=0\r\n' } }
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

function makeAgent(os: AgentOs, hasInputPermission: boolean): Agent {
  return {
    id: AGENT_ID,
    tenant_id: TENANT_ID,
    name: `mobile-${os}`,
    os,
    is_online: true,
    status: 'online',
    agent_version: '0.7.2',
    capabilities: {
      hw_encoders: [],
      codecs: ['h264'],
      has_input_permission: hasInputPermission,
      supports_clipboard: false,
      supports_file_transfer: false,
      max_simultaneous_sessions: 1,
    },
  } as unknown as Agent
}

function makeRig(os: AgentOs, hasInputPermission: boolean) {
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

  const agentRef = ref<Agent | null>(makeAgent(os, hasInputPermission))
  const rc = useRemoteControl(agentRef, { userId: () => null })
  return {
    rc,
    deliver(m: Record<string, unknown>) {
      for (const h of [...(handlers.get(String(m.t)) ?? [])]) h(m)
    },
    pc: () => FakePc.all[FakePc.all.length - 1]!,
  }
}

describe('useRemoteControl mobile target support (Android nav & iOS read-only)', () => {
  const origPc = globalThis.RTCPeerConnection
  beforeEach(() => {
    FakePc.all = []
    vi.useFakeTimers()
    ;(globalThis as unknown as { RTCPeerConnection: unknown }).RTCPeerConnection = FakePc
  })
  afterEach(() => {
    vi.useRealTimers()
    ;(globalThis as unknown as { RTCPeerConnection: unknown }).RTCPeerConnection = origPc
  })

  it('pins Android navigation HID mappings and emits press+release pairs when INPUT is granted', async () => {
    expect(ANDROID_NAV_KEYS).toEqual({
      back: { code: 0x29, mods: 0x00 },
      home: { code: 0x28, mods: 0x08 },
      recents: { code: 0x2b, mods: 0x04 },
    })

    const rig = makeRig('android', true)
    const connectPromise = rig.rc.connect(AGENT_ID, 'VIEW | INPUT')
    await vi.advanceTimersByTimeAsync(10)
    await connectPromise

    rig.deliver({
      t: 'rc:session.created',
      session_id: SESSION_ID,
      agent_id: AGENT_ID,
      permissions: 'VIEW | INPUT',
    })
    expect(rig.rc.inputGranted.value).toBe(true)

    const inputDc =
      rig.pc().channels.find((c) => c.label === 'input-reliable') ??
      rig.pc().channels.find((c) => c.label === 'input')!
    inputDc.open()

    rig.rc.sendAndroidNav('back')
    rig.rc.sendAndroidNav('home')
    rig.rc.sendAndroidNav('recents')

    const events = inputDc.sent.map((raw) => JSON.parse(raw))
    expect(events).toEqual([
      { t: 'key', code: 0x29, down: true, mods: 0x00, seq: 1 },
      { t: 'key', code: 0x29, down: false, mods: 0x00, seq: 2 },
      { t: 'key', code: 0x28, down: true, mods: 0x08, seq: 3 },
      { t: 'key', code: 0x28, down: false, mods: 0x08, seq: 4 },
      { t: 'key', code: 0x2b, down: true, mods: 0x04, seq: 5 },
      { t: 'key', code: 0x2b, down: false, mods: 0x04, seq: 6 },
    ])
    rig.rc.disconnect()
  })

  it('keeps iOS targets strictly view-only and drops input commands even if permissions omit stripping', async () => {
    const rig = makeRig('ios', false)
    const connectPromise = rig.rc.connect(AGENT_ID, 'VIEW | INPUT')
    await vi.advanceTimersByTimeAsync(10)
    await connectPromise

    rig.deliver({
      t: 'rc:session.created',
      session_id: SESSION_ID,
      agent_id: AGENT_ID,
      permissions: 'VIEW | INPUT',
    })
    expect(rig.rc.inputGranted.value).toBe(false)

    const inputDc =
      rig.pc().channels.find((c) => c.label === 'input-reliable') ??
      rig.pc().channels.find((c) => c.label === 'input')!
    inputDc.open()
    rig.rc.sendKey(0x29, true, 0)
    rig.rc.sendAndroidNav('home')
    expect(inputDc.sent).toEqual([])
    rig.rc.disconnect()
  })

  it('enforces read-only mode when an Android agent reports has_input_permission=false', async () => {
    const rig = makeRig('android', false)
    const connectPromise = rig.rc.connect(AGENT_ID, 'VIEW | INPUT')
    await vi.advanceTimersByTimeAsync(10)
    await connectPromise

    rig.deliver({
      t: 'rc:session.created',
      session_id: SESSION_ID,
      agent_id: AGENT_ID,
      permissions: 'VIEW | INPUT',
    })
    expect(rig.rc.inputGranted.value).toBe(false)
    rig.rc.disconnect()
  })
})
