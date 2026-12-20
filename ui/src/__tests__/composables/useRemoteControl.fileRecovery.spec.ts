// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//
// End-to-end recovery, integrity, and fault-injection tests for Web UI file
// transfers (`useRemoteControl.ts`):
//   1. Single-DC upload: mid-stream drop + prefix_sha256 resume + whole-file SHA-256
//   2. Single-DC upload: drop AFTER files:end before files:complete (no hang!)
//   3. Single-DC upload: agent rejects files:resume -> fresh files:begin fallback
//   4. Single-DC upload: corrupt prefix_sha256 -> auto-cancel & restart from 0
//   5. Single-DC upload: mismatched files:complete.sha256 -> fail closed
//   6. Single-DC download (stream): mid-download DC drop -> reconnect -> offset + if_etag resume + SHA-256
//   7. Single-DC download: remote file mutated mid-download (etag mismatch) -> truncate/seek(0) & restart
//   8. Single-DC download: truncated eof or bad eof.sha256 -> fail closed & abort writable
//   9. Folder ZIP download: mid-zip DC drop -> reconnect -> truncate/seek(0) retry + SHA-256
//  10. cancelDownload & cancelUpload during 'reconnecting' state settle cleanly
//  11. X14 striped download: single stripe drop -> retries ONLY failed stripe & completes
//  12. X14 striped download: exhausted retries -> falls back to single-DC resumable reusing open writable
//  13. X14 striped upload: single stripe drop -> retries ONLY failed stripe & completes with SHA-256
//  14. X14 striped upload: child prepare failure -> falls back to single-DC resumable
//  15. X14 revocation: never silently falls back on explicit revocation
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { ref } from 'vue'
import { createPinia, setActivePinia } from 'pinia'

vi.mock('@/api/client', () => ({ api: { get: vi.fn(async () => ({ ice_servers: [] })) } }))

import { useRemoteControl } from '@/composables/useRemoteControl'
import { StreamingSha256 } from '@/utils/sha256'
import { useWsStore } from '@/stores/ws'
import type { Agent } from '@/stores/agents'

const AGENT_ID = '69f0000000000000000000c9'
const TENANT_ID = '69f0000000000000000000a9'

function deterministicBytes(len: number, seed = 0x51a7f00d): Uint8Array {
  const out = new Uint8Array(len)
  let x = seed >>> 0
  for (let i = 0; i < len; i += 1) {
    x = (Math.imul(x, 1664525) + 1013904223) >>> 0
    out[i] = (x >>> 24) & 0xff
  }
  return out
}

function sha256Hex(bytes: Uint8Array): string {
  const h = new StreamingSha256()
  h.update(bytes)
  return h.digestHex()
}

function concatChunks(chunks: Uint8Array[]): Uint8Array<ArrayBuffer> {
  const total = chunks.reduce((s, c) => s + c.byteLength, 0)
  const out = new Uint8Array(new ArrayBuffer(total))
  let off = 0
  for (const c of chunks) {
    out.set(c, off)
    off += c.byteLength
  }
  return out
}

class MemoryWritable {
  buf: Uint8Array = new Uint8Array(0)
  pos = 0
  closed = false
  aborted = false
  abortReason: unknown = null
  truncateCalls: number[] = []
  seekCalls: number[] = []

  async write(data: ArrayBuffer | Uint8Array | Blob): Promise<void> {
    if (this.closed || this.aborted) throw new Error('writable already finalized')
    let bytes: Uint8Array
    if (data instanceof Uint8Array) bytes = data
    else if (data instanceof ArrayBuffer) bytes = new Uint8Array(data)
    else bytes = new Uint8Array(await data.arrayBuffer())
    const needed = this.pos + bytes.byteLength
    if (needed > this.buf.byteLength) {
      const grown = new Uint8Array(needed)
      grown.set(this.buf, 0)
      this.buf = grown
    }
    this.buf.set(bytes, this.pos)
    this.pos += bytes.byteLength
  }

  async seek(position: number): Promise<void> {
    this.seekCalls.push(position)
    this.pos = position
  }

  async truncate(size: number): Promise<void> {
    this.truncateCalls.push(size)
    const next = new Uint8Array(size)
    next.set(this.buf.subarray(0, Math.min(size, this.buf.byteLength)), 0)
    this.buf = next
    if (this.pos > size) this.pos = size
  }

  async close(): Promise<void> {
    this.closed = true
  }

  async abort(reason?: unknown): Promise<void> {
    this.aborted = true
    this.abortReason = reason
  }
}

class FakeChannel {
  readyState: 'connecting' | 'open' | 'closed' = 'connecting'
  binaryType = 'blob'
  bufferedAmount = 0
  bufferedAmountLowThreshold = 0
  onopen: (() => void) | null = null
  onclose: (() => void) | null = null
  onmessage: ((ev: { data: unknown }) => void) | null = null
  onbufferedamountlow: (() => void) | null = null
  sent: unknown[] = []
  onSendHook: ((data: unknown, ch: FakeChannel) => void) | null = null
  asyncClose = false

  constructor(readonly label: string) {}

  send(d: unknown) {
    if (this.readyState !== 'open') {
      throw new Error(`channel ${this.label} not open`)
    }
    this.sent.push(d)
    this.onSendHook?.(d, this)
  }

  open() {
    this.readyState = 'open'
    this.onopen?.()
  }

  close() {
    if (this.readyState === 'closed') return
    this.readyState = 'closed'
    if (this.asyncClose) {
      queueMicrotask(() => this.onclose?.())
    } else {
      this.onclose?.()
    }
  }

  deliver(data: unknown) {
    if (this.readyState !== 'open') return
    this.onmessage?.({ data })
  }

  addEventListener() {}
  removeEventListener() {}
}

class FakePc {
  static all: FakePc[] = []
  static onConstruct: ((pc: FakePc) => void) | null = null
  connectionState = 'new'
  closed = false
  bytes = 0
  channels: FakeChannel[] = []
  onconnectionstatechange: (() => void) | null = null
  ontrack: unknown = null
  onicecandidate: ((ev: { candidate: unknown }) => void) | null = null

  constructor(public config: unknown) {
    FakePc.all.push(this)
    FakePc.onConstruct?.(this)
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
    this.bytes += 10_000
    return new Map([
      ['in', { type: 'inbound-rtp', kind: 'video', bytesReceived: this.bytes, timestamp: Date.now() }],
    ])
  }

  async createOffer() {
    return {
      type: 'offer',
      sdp:
        'v=0\r\n' +
        'o=- 1 2 IN IP4 127.0.0.1\r\n' +
        's=-\r\n' +
        't=0 0\r\n' +
        'a=fingerprint:sha-256 00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF\r\n',
    }
  }

  async setLocalDescription() {}
  async setRemoteDescription() {}
  async addIceCandidate() {}

  close() {
    this.closed = true
    this.connectionState = 'closed'
    for (const c of this.channels) c.close()
  }

  setState(s: string) {
    this.connectionState = s
    this.onconnectionstatechange?.()
  }

  addEventListener() {}
  removeEventListener() {}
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

type Msg = Record<string, unknown>

const activeRigs: Array<{ rc: ReturnType<typeof useRemoteControl> }> = []

function makeRig(opts?: { supportsResume?: boolean; userId?: () => string }) {
  setActivePinia(createPinia())
  const ws = useWsStore()
  const sent: Msg[] = []
  const handlers = new Map<string, Set<(m: Msg) => void>>()
  let onWsSend: ((m: Msg) => void) | null = null

  ws.sendRaw = (m: unknown) => {
    if (ws.status === 'connected') {
      sent.push(m as Msg)
      onWsSend?.(m as Msg)
    }
  }
  ws.onRcMessage = (t: string, h: (m: Msg) => void) => {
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
    name: 'gpu-host-1',
    is_online: true,
    os: 'linux',
    capabilities: {
      files: opts?.supportsResume === false ? ['upload', 'download'] : ['upload', 'download', 'resume'],
    },
  } as unknown as Agent)

  const rc = useRemoteControl(agentRef, {
    userId: opts?.userId ?? (() => '69f0000000000000000000b9'),
  })
  activeRigs.push({ rc })

  const deliver = (m: Msg) => {
    for (const h of [...(handlers.get(String(m.t)) ?? [])]) h(m)
  }

  const rig = {
    rc,
    ws,
    agentRef,
    sent,
    deliver,
    setOnWsSend(fn: ((m: Msg) => void) | null) {
      onWsSend = fn
    },
    pc: () => FakePc.all[FakePc.all.length - 1]!,
    control: () => FakePc.all[FakePc.all.length - 1]!.channels.find((c) => c.label === 'control')!,
    files: () => FakePc.all[FakePc.all.length - 1]!.channels.find((c) => c.label === 'files')!,
    async connectSession(sid: string, permissions = 'VIEW | INPUT | FILES', features_refused?: Record<string, string>) {
      await rc.connect(AGENT_ID, 'VIEW | INPUT | FILES')
      deliver({
        t: 'rc:session.created',
        session_id: sid,
        agent_id: AGENT_ID,
        permissions,
        features_refused,
      })
      deliver({ t: 'rc:ready', session_id: sid })
      await vi.advanceTimersByTimeAsync(10)
      deliver({ t: 'rc:sdp.answer', session_id: sid, sdp: 'v=0\r\n' })
      await vi.advanceTimersByTimeAsync(10)
      const pc = rig.pc()
      pc.setState('connected')
      rig.control().open()
      rig.files().open()
      await vi.advanceTimersByTimeAsync(10)
    },
    async simulateReconnect(nextSid: string, onNewFilesChannel: (ch: FakeChannel) => void) {
      const prevCount = FakePc.all.length
      // Trigger disconnect via agent_disconnect restart notice on control DC so
      // useRemoteControl enters 'reconnecting' and sends a fresh rc:session.request.
      rig.files().close()
      rig.control().deliver(
        JSON.stringify({
          t: 'rc:ended',
          reason: 'agent_disconnect',
          limit: 'restart',
          eta_ms: 100,
        }),
      )
      // Advance through reconnect backoff ladder until a new session request is sent.
      for (let i = 0; i < 20; i += 1) {
        await vi.advanceTimersByTimeAsync(250)
        const reqs = sent.filter((m) => m.t === 'rc:session.request')
        if (reqs.length >= 2) break
      }
      deliver({
        t: 'rc:session.created',
        session_id: nextSid,
        agent_id: AGENT_ID,
        permissions: 'VIEW | INPUT | FILES',
      })
      deliver({ t: 'rc:ready', session_id: nextSid })
      await vi.advanceTimersByTimeAsync(10)
      deliver({ t: 'rc:sdp.answer', session_id: nextSid, sdp: 'v=0\r\n' })
      await vi.advanceTimersByTimeAsync(10)
      expect(FakePc.all.length).toBeGreaterThan(prevCount)
      const newPc = rig.pc()
      const newFiles = rig.files()
      onNewFilesChannel(newFiles)
      newPc.setState('connected')
      rig.control().open()
      newFiles.open()
      await vi.advanceTimersByTimeAsync(2000)
    },
  }
  return rig
}

const realSetTimeout = globalThis.setTimeout.bind(globalThis)

async function flushMicrotasks(rounds = 12) {
  for (let i = 0; i < rounds; i += 1) {
    await Promise.resolve()
  }
}

async function driveUntilSettled<T>(p: Promise<T>, stepMs = 200, maxSteps = 200): Promise<T> {
  let settled = false
  let value!: T
  let err: unknown
  let hasErr = false
  p.then(
    (v) => {
      settled = true
      value = v
    },
    (e) => {
      settled = true
      hasErr = true
      err = e
    },
  )
  for (let i = 0; i < maxSteps && !settled; i += 1) {
    await new Promise<void>((r) => realSetTimeout(r, 2))
    if (settled) break
    await vi.advanceTimersByTimeAsync(stepMs)
    await flushMicrotasks(4)
  }
  if (!settled) return await p
  if (hasErr) throw err
  return value
}

beforeEach(() => {
  FakePc.all = []
  FakePc.onConstruct = null
  vi.stubGlobal('RTCPeerConnection', FakePc)
  vi.useFakeTimers()
  vi.setSystemTime(1_800_000_000_000)
})

afterEach(() => {
  while (activeRigs.length > 0) {
    try {
      activeRigs.pop()?.rc.disconnect()
    } catch {
      /* ignore */
    }
  }
  FakePc.onConstruct = null
  vi.useRealTimers()
  vi.unstubAllGlobals()
  delete (window as unknown as { showSaveFilePicker?: unknown }).showSaveFilePicker
})

describe('manager copy on the Files channel', () => {
  const item = { name: 'report.bin', size: 3, is_dir: false }
  const sid = '69f000000000000000000399'

  it('keeps the same copy on a device/account snapshot refresh but invalidates a changed identity', async () => {
    const account = ref({ id: 'manager' })
    const rig = makeRig({ userId: () => account.value.id })
    await rig.connectSession(sid)
    const session = rig.rc.fileCopySession.value
    expect(session).not.toBeNull()
    const reading = rig.rc.readFileForCopy('/src', item, new AbortController().signal)
    await flushMicrotasks()
    const dc = rig.files()
    const id = JSON.parse(String(dc.sent.at(-1))).id
    rig.agentRef.value = { ...rig.agentRef.value!, name: 'renamed' }
    account.value = { ...account.value }
    const payload = new Uint8Array([1, 2, 3])
    dc.deliver(JSON.stringify({ t: 'files:offer', id, name: item.name, size: 3 }))
    dc.deliver(payload.buffer)
    dc.deliver(JSON.stringify({ t: 'files:eof', id, bytes: 3, sha256: sha256Hex(payload) }))
    await expect(reading).resolves.toMatchObject({ name: item.name, size: 3 })
    expect(rig.rc.fileCopySession.value).toBe(session)
    account.value = { id: 'another-manager' }
    expect(rig.rc.fileCopySession.value).toBeNull()
  })

  it('keeps the upload slot during reconnect and frees it after cancellation or a device error', async () => {
    const rig = makeRig()
    await rig.connectSession(sid)
    const dc = rig.files()
    const file = new File(['abc'], 'ordinary.txt')
    const first = rig.rc.uploadFiles([file])
    await vi.advanceTimersByTimeAsync(50)
    const id = JSON.parse(String(dc.sent[0])).id
    dc.close()
    dc.open()
    const count = dc.sent.length
    const blocked = rig.rc.uploadFiles([file], { destPath: '/out', copySignal: new AbortController().signal })
    await vi.advanceTimersByTimeAsync(10)
    expect(dc.sent).toHaveLength(count)
    expect((await blocked)[0]).toMatchObject({ ok: false })
    rig.rc.cancelUpload(id)
    expect((await first)[0]).toMatchObject({ ok: false })
    const retry = rig.rc.uploadFiles([file], { destPath: '/out', copySignal: new AbortController().signal })
    await vi.advanceTimersByTimeAsync(20)
    const begin = JSON.parse(String(dc.sent.at(-1)))
    expect(begin.t).toBe('files:begin')
    dc.deliver(JSON.stringify({ t: 'files:error', id: begin.id, message: 'permission denied' }))
    expect((await retry)[0]).toMatchObject({ ok: false, error: 'permission denied' })
    const last = rig.rc.uploadFile(file)
    await vi.advanceTimersByTimeAsync(20)
    const end = JSON.parse(String(dc.sent.at(-1)))
    expect(end.t).toBe('files:end')
    dc.deliver(JSON.stringify({ t: 'files:complete', id: end.id, path: '/out/ordinary.txt', bytes: 3, sha256: end.sha256 }))
    expect(await last).toMatchObject({ path: '/out/ordinary.txt' })
  })

  it.each([true, false])('refuses overlapping uploads before any second begin or binary frame (copy first: %s)', async copyFirst => {
    const rig = makeRig()
    await rig.connectSession(sid)
    const dc = rig.files()
    const signal = new AbortController().signal
    const start = (copy: boolean) => rig.rc.uploadFiles([new File([copy ? 'abc' : 'xyz'], copy ? 'a.txt' : 'b.txt')],
      { destPath: '/out', copySignal: copy ? signal : undefined })
    const first = start(copyFirst)
    const second = start(!copyFirst)
    await vi.advanceTimersByTimeAsync(100)
    const commands = () => dc.sent.filter(x => typeof x === 'string').map(x => JSON.parse(x))
    const begins = () => commands().filter(x => x.t === 'files:begin')
    const binary = () => dc.sent.filter(x => typeof x !== 'string') as ArrayBuffer[]
    expect(begins()).toHaveLength(1)
    const begin = begins()[0]
    expect(begin.name).toBe(copyFirst ? 'a.txt' : 'b.txt')
    expect(binary()).toHaveLength(copyFirst ? 0 : 1)
    expect((await second)[0]).toMatchObject({ ok: false, error: expect.stringMatching(/upload.*(progress|active)/i) })
    const path = '/out/' + begin.name
    dc.deliver(JSON.stringify({ t: 'files:accepted', id: begin.id, path }))
    await vi.advanceTimersByTimeAsync(100)
    expect(binary()).toHaveLength(1)
    expect(new TextDecoder().decode(binary()[0])).toBe(copyFirst ? 'abc' : 'xyz')
    const end = commands().find(x => x.t === 'files:end')
    dc.deliver(JSON.stringify({ t: 'files:complete', id: begin.id, path, bytes: 3, sha256: end.sha256 }))
    expect((await first)[0]).toMatchObject({ ok: true, path })
    const next = start(!copyFirst)
    await vi.advanceTimersByTimeAsync(100)
    expect(begins()).toHaveLength(2)
    rig.rc.cancelUpload(begins()[1].id)
    expect((await next)[0]).toMatchObject({ ok: false })
  })

  it('reserves the parent upload during child setup and keeps it through single-channel fallback', async () => {
    const rig = makeRig()
    await rig.connectSession(sid)
    const file = new File(['abc'], item.name)
    const copy = () => rig.rc.uploadFiles([file], { destPath: '/out', copySignal: new AbortController().signal })
    let duringFallback: ReturnType<typeof copy> | undefined
    let begins = 0
    const dc = rig.files()
    dc.onSendHook = data => {
      if (typeof data !== 'string') return
      const msg = JSON.parse(data)
      if (msg.t === 'files:begin') {
        begins++
        if (begins === 1) duringFallback = copy()
      } else if (msg.t === 'files:end') {
        dc.deliver(JSON.stringify({ t: 'files:complete', id: msg.id, path: '/out/report.bin', bytes: 3, sha256: msg.sha256 }))
      }
    }
    // Missing registration acknowledgement forces the ordinary child upload
    // to fall back to the parent, retaining its own transfer row.
    const original = rig.rc.uploadFiles([file], { childConnections: 1 })
    expect((await copy())[0]).toMatchObject({ ok: false })
    expect(dc.sent).toHaveLength(0)
    expect((await driveUntilSettled(original, 1000, 60))[0]).toMatchObject({ ok: true })
    expect(begins).toBe(1)
    expect(await duringFallback).toMatchObject([{ ok: false }])
    expect(dc.sent.filter(x => typeof x !== 'string')).toHaveLength(1)
  })

  it('keeps the verified bytes in memory and waits for the destination directory before upload', async () => {
    const rig = makeRig()
    await rig.connectSession(sid)
    const picker = vi.fn()
    Object.assign(window, { showSaveFilePicker: picker })
    const payload = new Uint8Array([1, 2, 3])
    const signal = new AbortController().signal
    const dc = rig.files()
    dc.onSendHook = data => {
      const { t, path, id } = JSON.parse(String(data))
      if (t !== 'files:get') return
      expect(path).toBe('/src/report.bin')
      dc.deliver(JSON.stringify({ t: 'files:offer', id, name: item.name, size: 3 }))
      dc.deliver(payload.buffer)
      dc.deliver(JSON.stringify({ t: 'files:eof', id, bytes: 3, sha256: sha256Hex(payload) }))
    }
    const file = await rig.rc.readFileForCopy('/src', item, signal)
    expect(picker).not.toHaveBeenCalled()
    expect(file.name).toBe(item.name)
    expect(new Uint8Array(await file.arrayBuffer())).toEqual(payload)
    dc.onSendHook = null
    const sending = rig.rc.uploadFiles([file], { destPath: '/dest', copySignal: signal })
    await vi.advanceTimersByTimeAsync(100)
    const begin = JSON.parse(String(dc.sent.at(-1)))
    expect(begin).toMatchObject({ t: 'files:begin', name: item.name, dest_path: '/dest' })
    expect(dc.sent.some(packet => typeof packet !== 'string')).toBe(false)
    const path = '/dest/report (2).bin'
    dc.deliver(JSON.stringify({ t: 'files:accepted', id: begin.id, path }))
    await vi.advanceTimersByTimeAsync(100)
    expect(new Uint8Array(dc.sent.at(-2) as ArrayBuffer)).toEqual(payload)
    expect(JSON.parse(String(dc.sent.at(-1)))).toMatchObject({ t: 'files:end', sha256: sha256Hex(payload) })
    dc.deliver(JSON.stringify({ t: 'files:complete', id: begin.id, path, bytes: 3, sha256: sha256Hex(payload) }))
    expect(await sending).toEqual([{ ok: true, name: item.name, path, bytes: 3 }])
  })

  it.each(['wrong folder', 'cancel', 'channel closed'])('sends no file data on %s', async reason => {
    const rig = makeRig()
    await rig.connectSession(sid)
    const dc = rig.files()
    const controller = new AbortController()
    const sending = rig.rc.uploadFiles([new File(['abc'], item.name)], {
      destPath: '/dest', copySignal: controller.signal,
    })
    await vi.advanceTimersByTimeAsync(100)
    const begin = JSON.parse(String(dc.sent.at(-1)))
    expect(begin.t).toBe('files:begin')
    if (reason === 'wrong folder') {
      dc.deliver(JSON.stringify({ t: 'files:accepted', id: begin.id, path: '/dest-other/report.bin' }))
    } else if (reason === 'cancel') controller.abort()
    else dc.close()
    expect((await sending)[0]).toMatchObject({ ok: false })
    expect(dc.sent.some(packet => typeof packet !== 'string')).toBe(false)
    if (reason !== 'channel closed') expect(JSON.parse(String(dc.sent.at(-1))).t).toBe('files:cancel')
  })

  it('rejects changed offers, traversal and oversized files, and cancels a pending read', async () => {
    const rig = makeRig()
    await rig.connectSession(sid)
    const dc = rig.files()
    const controller = new AbortController()
    const read = (entry = item) => rig.rc.readFileForCopy('/src', entry, controller.signal)
    await expect(read({ ...item, name: '../secret' })).rejects.toThrow()
    await expect(read({ ...item, size: 64 * 1024 * 1024 + 1 })).rejects.toThrow()
    expect(dc.sent).toHaveLength(0)
    const changed = read()
    await flushMicrotasks()
    const id = JSON.parse(String(dc.sent.at(-1))).id
    dc.deliver(JSON.stringify({ t: 'files:offer', id, name: item.name, size: 10 }))
    await expect(changed).rejects.toThrow()
    const pending = read()
    await flushMicrotasks()
    controller.abort()
    await expect(pending).rejects.toThrow()
    expect(JSON.parse(String(dc.sent.at(-1))).t).toBe('files:cancel')
  })

  it('does not report success without a checked download and the final destination confirmation', async () => {
    const rig = makeRig()
    await rig.connectSession(sid)
    const dc = rig.files()
    const signal = new AbortController().signal
    const reading = rig.rc.readFileForCopy('/src', item, signal)
    await flushMicrotasks()
    const id = JSON.parse(String(dc.sent.at(-1))).id
    dc.deliver(JSON.stringify({ t: 'files:offer', id, name: item.name, size: 3 }))
    const payload = new Uint8Array([1, 2, 3])
    dc.deliver(payload.buffer)
    dc.deliver(JSON.stringify({ t: 'files:eof', id, bytes: 3 }))
    await expect(reading).rejects.toThrow('digest')
    const sending = rig.rc.uploadFiles([new File([payload], item.name)], { destPath: '/out', copySignal: signal })
    await vi.advanceTimersByTimeAsync(100)
    const begin = JSON.parse(String(dc.sent.at(-1)))
    dc.deliver(JSON.stringify({ t: 'files:accepted', id: begin.id, path: '/out/report.bin' }))
    await vi.advanceTimersByTimeAsync(100)
    dc.deliver(JSON.stringify({ t: 'files:complete', id: begin.id, path: '/other/report.bin', bytes: 3, sha256: sha256Hex(payload) }))
    expect((await sending)[0]).toMatchObject({ ok: false })
  })

  it.each(['VIEW | INPUT', 'VIEW | NOT_FILES', 'FILES'])('requires the exact effective grant and no refusal (%s)', async permissions => {
    const rig = makeRig()
    await rig.connectSession(sid, permissions, permissions === 'FILES' ? { files: 'needs_consent' } : undefined)
    expect(rig.rc.fileCopySession.value).toBeNull()
    await expect(rig.rc.readFileForCopy('/src', item, new AbortController().signal)).rejects.toThrow()
    expect(rig.files().sent).toHaveLength(0)
  })
})

describe('useRemoteControl file transfer recovery & integrity (0.5.1)', () => {
  it('single-DC upload resumes across mid-upload DC drop with prefix_sha256 + whole-file sha256', async () => {
    const rig = makeRig()
    await rig.connectSession('69f000000000000000000101')

    const payload = deterministicBytes(140 * 1024, 1) // 140 KiB (> 2 chunks of 64 KiB)
    const expectedSha = sha256Hex(payload)
    const file = new File([payload.buffer as ArrayBuffer], 'model.bin')

    const received = new Map<string, Uint8Array>()
    let currentId = ''
    let droppedOnce = false
    let sawResumePrefixSha: string | undefined
    let sawEndSha: string | undefined

    const attachAgentHandler = (ch: FakeChannel) => {
      ch.onSendHook = (data) => {
        if (typeof data === 'string') {
          const msg = JSON.parse(data)
          if (msg.t === 'files:begin') {
            currentId = msg.id
            received.set(currentId, new Uint8Array(0))
            ch.deliver(JSON.stringify({ t: 'files:accepted', id: currentId, path: '/tmp/model.bin' }))
          } else if (msg.t === 'files:resume') {
            currentId = msg.id
            sawResumePrefixSha = msg.sha256_prefix
            const partial = received.get(currentId) ?? new Uint8Array(0)
            const accepted = Math.min(msg.offset, partial.byteLength)
            const truncated = partial.subarray(0, accepted)
            received.set(currentId, truncated)
            ch.deliver(
              JSON.stringify({
                t: 'files:resumed',
                id: currentId,
                accepted_offset: accepted,
                prefix_sha256: sha256Hex(truncated),
              }),
            )
          } else if (msg.t === 'files:end') {
            sawEndSha = msg.sha256
            const assembled = received.get(msg.id) ?? new Uint8Array(0)
            const actualSha = sha256Hex(assembled)
            ch.deliver(
              JSON.stringify({
                t: 'files:complete',
                id: msg.id,
                path: '/tmp/model.bin',
                bytes: assembled.byteLength,
                sha256: actualSha,
              }),
            )
          }
          return
        }
        const chunk = new Uint8Array(data as ArrayBuffer)
        const prev = received.get(currentId) ?? new Uint8Array(0)
        const next = concatChunks([prev, chunk])
        received.set(currentId, next)
        ch.deliver(JSON.stringify({ t: 'files:progress', id: currentId, bytes: next.byteLength }))
        if (!droppedOnce && next.byteLength >= 64 * 1024) {
          droppedOnce = true
          // Drop files DC mid-upload!
          queueMicrotask(() => {
            void rig.simulateReconnect('69f000000000000000000102', attachAgentHandler)
          })
        }
      }
    }

    attachAgentHandler(rig.files())
    const uploadPromise = rig.rc.uploadFiles([file], { childConnections: 0 })
    // Advance timers so reconnect backoff & pump settle
    for (let i = 0; i < 40; i += 1) {
      await vi.advanceTimersByTimeAsync(200)
      await flushMicrotasks()
    }
    const [res] = await uploadPromise
    expect(res).toEqual({ ok: true, name: 'model.bin', path: '/tmp/model.bin', bytes: payload.byteLength })
    expect(droppedOnce).toBe(true)
    expect(sawResumePrefixSha).toBe(sha256Hex(payload.subarray(0, 64 * 1024)))
    expect(sawEndSha).toBe(expectedSha)
    expect(received.get(currentId)).toEqual(payload)
  })

  it('single-DC upload does NOT hang if DC drops AFTER files:end before files:complete', async () => {
    const rig = makeRig()
    await rig.connectSession('69f000000000000000000111')

    const payload = deterministicBytes(80 * 1024, 2)
    const expectedSha = sha256Hex(payload)
    const file = new File([payload.buffer as ArrayBuffer], 'post-end.bin')

    let currentId = ''
    let buf = new Uint8Array(0)
    let droppedAfterEnd = false

    const attachAgentHandler = (ch: FakeChannel) => {
      ch.onSendHook = (data) => {
        if (typeof data === 'string') {
          const msg = JSON.parse(data)
          if (msg.t === 'files:begin') {
            currentId = msg.id
            buf = new Uint8Array(0)
            ch.deliver(JSON.stringify({ t: 'files:accepted', id: currentId, path: '/tmp/post-end.bin' }))
          } else if (msg.t === 'files:resume') {
            currentId = msg.id
            const accepted = Math.min(msg.offset, buf.byteLength)
            buf = buf.subarray(0, accepted)
            ch.deliver(
              JSON.stringify({
                t: 'files:resumed',
                id: currentId,
                accepted_offset: accepted,
                prefix_sha256: sha256Hex(buf),
              }),
            )
          } else if (msg.t === 'files:end') {
            if (!droppedAfterEnd) {
              droppedAfterEnd = true
              // Drop DC right after receiving files:end BEFORE sending files:complete!
              queueMicrotask(() => {
                void rig.simulateReconnect('69f000000000000000000112', attachAgentHandler)
              })
              return
            }
            ch.deliver(
              JSON.stringify({
                t: 'files:complete',
                id: msg.id,
                path: '/tmp/post-end.bin',
                bytes: buf.byteLength,
                sha256: sha256Hex(buf),
              }),
            )
          }
          return
        }
        buf = concatChunks([buf, new Uint8Array(data as ArrayBuffer)])
        ch.deliver(JSON.stringify({ t: 'files:progress', id: currentId, bytes: buf.byteLength }))
      }
    }

    attachAgentHandler(rig.files())
    const uploadPromise = rig.rc.uploadFiles([file], { childConnections: 0 })
    for (let i = 0; i < 40; i += 1) {
      await vi.advanceTimersByTimeAsync(200)
      await flushMicrotasks()
    }
    const [res] = await uploadPromise
    expect(droppedAfterEnd).toBe(true)
    expect(res).toEqual({
      ok: true,
      name: 'post-end.bin',
      path: '/tmp/post-end.bin',
      bytes: payload.byteLength,
    })
    expect(sha256Hex(buf)).toBe(expectedSha)
  })

  it('single-DC upload falls back to fresh files:begin when agent rejects files:resume', async () => {
    const rig = makeRig()
    await rig.connectSession('69f000000000000000000121')

    const payload = deterministicBytes(100 * 1024, 3)
    const file = new File([payload.buffer as ArrayBuffer], 'fallback.bin')
    const beginIds: string[] = []
    let buf = new Uint8Array(0)
    let droppedOnce = false

    const attachAgentHandler = (ch: FakeChannel) => {
      ch.onSendHook = (data) => {
        if (typeof data === 'string') {
          const msg = JSON.parse(data)
          if (msg.t === 'files:begin') {
            beginIds.push(msg.id)
            buf = new Uint8Array(0)
            ch.deliver(JSON.stringify({ t: 'files:accepted', id: msg.id, path: '/tmp/fallback.bin' }))
          } else if (msg.t === 'files:resume') {
            // Simulate agent restarted & partial is gone!
            ch.deliver(JSON.stringify({ t: 'files:error', id: msg.id, message: 'unknown partial id' }))
          } else if (msg.t === 'files:end') {
            ch.deliver(
              JSON.stringify({
                t: 'files:complete',
                id: msg.id,
                path: '/tmp/fallback.bin',
                bytes: buf.byteLength,
                sha256: sha256Hex(buf),
              }),
            )
          }
          return
        }
        buf = concatChunks([buf, new Uint8Array(data as ArrayBuffer)])
        ch.deliver(
          JSON.stringify({
            t: 'files:progress',
            id: beginIds[beginIds.length - 1],
            bytes: buf.byteLength,
          }),
        )
        if (!droppedOnce && buf.byteLength >= 64 * 1024) {
          droppedOnce = true
          queueMicrotask(() => {
            void rig.simulateReconnect('69f000000000000000000122', attachAgentHandler)
          })
        }
      }
    }

    attachAgentHandler(rig.files())
    const uploadPromise = rig.rc.uploadFiles([file], { childConnections: 0 })
    for (let i = 0; i < 40; i += 1) {
      await vi.advanceTimersByTimeAsync(200)
      await flushMicrotasks()
    }
    const [res] = await uploadPromise
    expect(beginIds.length).toBe(2)
    expect(beginIds[1]).not.toBe(beginIds[0])
    expect(res).toEqual({
      ok: true,
      name: 'fallback.bin',
      path: '/tmp/fallback.bin',
      bytes: payload.byteLength,
    })
    expect(buf).toEqual(payload)
  })

  it('single-DC upload fails closed on files:complete SHA-256 mismatch', async () => {
    const rig = makeRig()
    await rig.connectSession('69f000000000000000000131')

    const payload = deterministicBytes(32 * 1024, 4)
    const file = new File([payload.buffer as ArrayBuffer], 'corrupt.bin')
    rig.files().onSendHook = (data, ch) => {
      if (typeof data !== 'string') return
      const msg = JSON.parse(data)
      if (msg.t === 'files:begin') {
        ch.deliver(JSON.stringify({ t: 'files:accepted', id: msg.id, path: '/tmp/corrupt.bin' }))
      } else if (msg.t === 'files:end') {
        ch.deliver(
          JSON.stringify({
            t: 'files:complete',
            id: msg.id,
            path: '/tmp/corrupt.bin',
            bytes: payload.byteLength,
            sha256: '0'.repeat(64),
          }),
        )
      }
    }

    const [res] = await rig.rc.uploadFiles([file], { childConnections: 0 })
    expect(res!.ok).toBe(false)
    if (!res!.ok) {
      expect(res!.error).toMatch(/SHA-256 mismatch/i)
    }
  })

  it('single-DC stream download resumes across mid-download drop with offset + if_etag and verifies SHA-256', async () => {
    const rig = makeRig()
    await rig.connectSession('69f000000000000000000201')

    const payload = deterministicBytes(192 * 1024, 5)
    const etag = `${payload.byteLength}:1700000000000`
    const writable = new MemoryWritable()
    ;(window as unknown as { showSaveFilePicker: unknown }).showSaveFilePicker = vi.fn(async () => ({
      createWritable: async () => writable,
    }))

    const seenRequests: Array<{ offset?: number; if_etag?: string }> = []
    let droppedOnce = false

    const attachAgentHandler = (ch: FakeChannel) => {
      ch.onSendHook = (data) => {
        if (typeof data !== 'string') return
        const msg = JSON.parse(data)
        if (msg.t !== 'files:get') return
        seenRequests.push({ offset: msg.offset, if_etag: msg.if_etag })
        const start = typeof msg.offset === 'number' ? msg.offset : 0
        ch.deliver(
          JSON.stringify({
            t: 'files:offer',
            id: msg.id,
            name: 'archive.bin',
            size: payload.byteLength,
            offset: start,
            etag,
          }),
        )
        if (!droppedOnce) {
          droppedOnce = true
          // Send first 80 KiB then drop DC!
          const part1 = payload.slice(0, 80 * 1024)
          ch.deliver(part1.buffer)
          queueMicrotask(() => {
            void rig.simulateReconnect('69f000000000000000000202', attachAgentHandler)
          })
          return
        }
        // Resume attempt: send remaining bytes + segment SHA-256!
        const rem = payload.slice(start)
        ch.deliver(rem.buffer)
        ch.deliver(
          JSON.stringify({
            t: 'files:eof',
            id: msg.id,
            bytes: rem.byteLength,
            sha256: sha256Hex(rem),
          }),
        )
      }
    }

    attachAgentHandler(rig.files())
    const dlPromise = rig.rc.downloadFile('/data/archive.bin', 'archive.bin', {
      childConnections: 0,
    })
    for (let i = 0; i < 40; i += 1) {
      await vi.advanceTimersByTimeAsync(200)
      await flushMicrotasks()
    }
    const res = await dlPromise
    expect(res).toEqual({ name: 'archive.bin', bytes: payload.byteLength })
    expect(seenRequests.length).toBe(2)
    expect(seenRequests[0]).toEqual({ offset: undefined, if_etag: undefined })
    expect(seenRequests[1]).toEqual({ offset: 80 * 1024, if_etag: etag })
    expect(writable.closed).toBe(true)
    expect(writable.aborted).toBe(false)
    expect(writable.buf).toEqual(payload)
  })

  it('single-DC download auto-restarts from 0 via truncate/seek when remote file mutates (etag mismatch)', async () => {
    const rig = makeRig()
    await rig.connectSession('69f000000000000000000211')

    const v1 = deterministicBytes(120 * 1024, 11)
    const v2 = deterministicBytes(150 * 1024, 22)
    const etagV1 = `${v1.byteLength}:1000`
    const etagV2 = `${v2.byteLength}:2000`
    const writable = new MemoryWritable()
    ;(window as unknown as { showSaveFilePicker: unknown }).showSaveFilePicker = vi.fn(async () => ({
      createWritable: async () => writable,
    }))

    let call = 0
    const attachAgentHandler = (ch: FakeChannel) => {
      ch.onSendHook = (data) => {
        if (typeof data !== 'string') return
        const msg = JSON.parse(data)
        if (msg.t !== 'files:get') return
        call += 1
        if (call === 1) {
          ch.deliver(
            JSON.stringify({
              t: 'files:offer',
              id: msg.id,
              name: 'live.log',
              size: v1.byteLength,
              offset: 0,
              etag: etagV1,
            }),
          )
          ch.deliver(v1.slice(0, 50 * 1024).buffer)
          queueMicrotask(() => {
            void rig.simulateReconnect('69f000000000000000000212', attachAgentHandler)
          })
        } else if (call === 2) {
          // Client sends if_etag = etagV1, agent sees remote changed to etagV2!
          expect(msg.if_etag).toBe(etagV1)
          ch.deliver(
            JSON.stringify({
              t: 'files:error',
              id: msg.id,
              message: 'remote file changed since download started (etag mismatch)',
            }),
          )
        } else {
          // Client restarted cleanly from 0 without if_etag!
          expect(msg.offset).toBeUndefined()
          expect(msg.if_etag).toBeUndefined()
          ch.deliver(
            JSON.stringify({
              t: 'files:offer',
              id: msg.id,
              name: 'live.log',
              size: v2.byteLength,
              offset: 0,
              etag: etagV2,
            }),
          )
          ch.deliver(v2.slice().buffer)
          ch.deliver(
            JSON.stringify({
              t: 'files:eof',
              id: msg.id,
              bytes: v2.byteLength,
              sha256: sha256Hex(v2),
            }),
          )
        }
      }
    }

    attachAgentHandler(rig.files())
    const dlPromise = rig.rc.downloadFile('/var/log/live.log', 'live.log', { childConnections: 0 })
    for (let i = 0; i < 40; i += 1) {
      await vi.advanceTimersByTimeAsync(200)
      await flushMicrotasks()
    }
    const res = await dlPromise
    expect(call).toBe(3)
    expect(res).toEqual({ name: 'live.log', bytes: v2.byteLength })
    expect(writable.truncateCalls).toContain(0)
    expect(writable.seekCalls).toContain(0)
    expect(writable.closed).toBe(true)
    expect(writable.buf).toEqual(v2)
  })

  it('single-DC download fails closed and aborts writable on eof SHA-256 mismatch', async () => {
    const rig = makeRig()
    await rig.connectSession('69f000000000000000000221')

    const payload = deterministicBytes(64 * 1024, 33)
    const writable = new MemoryWritable()
    ;(window as unknown as { showSaveFilePicker: unknown }).showSaveFilePicker = vi.fn(async () => ({
      createWritable: async () => writable,
    }))

    rig.files().onSendHook = (data, ch) => {
      if (typeof data !== 'string') return
      const msg = JSON.parse(data)
      if (msg.t !== 'files:get') return
      ch.deliver(
        JSON.stringify({
          t: 'files:offer',
          id: msg.id,
          name: 'bad.bin',
          size: payload.byteLength,
          offset: 0,
          etag: '65536:1',
        }),
      )
      ch.deliver(payload.slice().buffer)
      ch.deliver(
        JSON.stringify({
          t: 'files:eof',
          id: msg.id,
          bytes: payload.byteLength,
          sha256: 'f'.repeat(64),
        }),
      )
    }

    await expect(
      rig.rc.downloadFile('/tmp/bad.bin', 'bad.bin', { childConnections: 0 }),
    ).rejects.toThrow(/SHA-256 verification failed/i)
    await flushMicrotasks()
    expect(writable.closed).toBe(false)
    expect(writable.aborted).toBe(true)
  })

  it('folder ZIP download retries cleanly via truncate/seek(0) across mid-zip drop', async () => {
    const rig = makeRig()
    await rig.connectSession('69f000000000000000000231')

    const zipBytes = deterministicBytes(96 * 1024, 44)
    const writable = new MemoryWritable()
    ;(window as unknown as { showSaveFilePicker: unknown }).showSaveFilePicker = vi.fn(async () => ({
      createWritable: async () => writable,
    }))

    let attempts = 0
    const attachAgentHandler = (ch: FakeChannel) => {
      ch.onSendHook = (data) => {
        if (typeof data !== 'string') return
        const msg = JSON.parse(data)
        if (msg.t !== 'files:get-folder') return
        attempts += 1
        ch.deliver(
          JSON.stringify({
            t: 'files:offer',
            id: msg.id,
            name: 'proj.zip',
            size: null,
            mime: 'application/zip',
          }),
        )
        if (attempts === 1) {
          ch.deliver(zipBytes.slice(0, 40 * 1024).buffer)
          queueMicrotask(() => {
            void rig.simulateReconnect('69f000000000000000000232', attachAgentHandler)
          })
          return
        }
        ch.deliver(zipBytes.slice().buffer)
        ch.deliver(
          JSON.stringify({
            t: 'files:eof',
            id: msg.id,
            bytes: zipBytes.byteLength,
            sha256: sha256Hex(zipBytes),
          }),
        )
      }
    }

    attachAgentHandler(rig.files())
    const dlPromise = rig.rc.downloadFolder('/srv/proj', 'proj.zip')
    for (let i = 0; i < 40; i += 1) {
      await vi.advanceTimersByTimeAsync(200)
      await flushMicrotasks()
    }
    const res = await dlPromise
    expect(attempts).toBe(2)
    expect(res).toEqual({ name: 'proj.zip', bytes: zipBytes.byteLength })
    expect(writable.truncateCalls).toContain(0)
    expect(writable.seekCalls).toContain(0)
    expect(writable.closed).toBe(true)
    expect(writable.buf).toEqual(zipBytes)
  })

  it('cancelDownload during reconnecting state settles cleanly and aborts writable', async () => {
    const rig = makeRig()
    await rig.connectSession('69f000000000000000000241')

    const payload = deterministicBytes(128 * 1024, 55)
    const writable = new MemoryWritable()
    ;(window as unknown as { showSaveFilePicker: unknown }).showSaveFilePicker = vi.fn(async () => ({
      createWritable: async () => writable,
    }))

    rig.files().onSendHook = (data, ch) => {
      if (typeof data !== 'string') return
      const msg = JSON.parse(data)
      if (msg.t !== 'files:get') return
      ch.deliver(
        JSON.stringify({
          t: 'files:offer',
          id: msg.id,
          name: 'big.iso',
          size: payload.byteLength,
          offset: 0,
          etag: '131072:1',
        }),
      )
      ch.deliver(payload.slice(0, 16 * 1024).buffer)
      // Drop files DC without reconnecting so transfer sits in 'reconnecting'.
      ch.close()
    }

    const dlPromise = rig.rc.downloadFile('/data/big.iso', 'big.iso', { childConnections: 0 })
    const rejection = dlPromise.catch((e: Error) => e)
    await vi.advanceTimersByTimeAsync(200)
    await flushMicrotasks()

    const row = rig.rc.transfers.value.find((t) => t.name === 'big.iso')
    expect(row).toBeDefined()
    expect(row!.status).toBe('reconnecting')

    rig.rc.cancelDownload(row!.id)
    const err = await rejection
    expect(err).toBeInstanceOf(Error)
    expect((err as Error).message).toMatch(/cancelled/i)
    await flushMicrotasks()
    expect(writable.aborted).toBe(true)
    expect(rig.rc.transfers.value.find((t) => t.id === row!.id)?.status).toBe('cancelled')
  })

  it('X14 striped download retries ONLY the dropped child stripe and completes byte-for-byte', async () => {
    const rig = makeRig()
    await rig.connectSession('69f000000000000000000301')

    const payload = deterministicBytes(128 * 1024, 66)
    const writable = new MemoryWritable()
    ;(window as unknown as { showSaveFilePicker: unknown }).showSaveFilePicker = vi.fn(async () => ({
      createWritable: async () => writable,
    }))

    let nextChildSeq = 0
    const stripeGetCounts = new Map<number, number>()
    const seenIfEtags: string[] = []
    const expectedEtag = `${payload.byteLength}:1700000000:42`

    // Primary files DC answers the authoritative metadata probe (offset=0, length=0)
    // with exact size + etag before stripes begin.
    rig.files().onSendHook = (data, ch) => {
      if (typeof data !== 'string') return
      const req = JSON.parse(data)
      if (req.t === 'files:get' && req.length === 0) {
        ch.deliver(
          JSON.stringify({
            t: 'files:offer',
            id: req.id,
            name: 'striped.bin',
            size: payload.byteLength,
            offset: 0,
            etag: expectedEtag,
          }),
        )
        ch.deliver(JSON.stringify({ t: 'files:eof', id: req.id, bytes: 0 }))
      }
    }

    // Control DC auto-acks file child register & prepare.
    rig.control().onSendHook = (data, ch) => {
      if (typeof data !== 'string') return
      const msg = JSON.parse(data)
      if (msg.t === 'rc:file.child.register') {
        ch.deliver(JSON.stringify({ t: 'rc:file.child.register.ack' }))
      } else if (msg.t === 'rc:file.child.prepare') {
        ch.deliver(JSON.stringify({ t: 'rc:file.child.prepare.ack', child_id: msg.child_id }))
      }
    }

    // Track child PCs created after initial parent connect so concurrent stripes
    // bind their exact childPc/filesDc without racing on FakePc.all.at(-1).
    const childPcQueue: FakePc[] = []
    FakePc.onConstruct = (pc) => childPcQueue.push(pc)

    // WS auto-responds to child reserve & offer.
    rig.setOnWsSend((msg) => {
      if (msg.t === 'rc:file.child.reserve') {
        nextChildSeq += 1
        const cid = `69f00000000000000001${nextChildSeq.toString(16).padStart(4, '0')}`
        queueMicrotask(() => {
          rig.deliver({
            t: 'rc:file.child.reserved',
            session_id: msg.session_id,
            transfer_id: msg.transfer_id,
            child_id: cid,
          })
        })
      } else if (msg.t === 'rc:file.sdp.offer') {
        const cid = String(msg.child_id)
        const childPc = childPcQueue.shift()!
        const childDc = childPc.channels.find((c) => c.label === 'files')!
        childDc.onSendHook = (d) => {
          if (typeof d !== 'string') return
          const req = JSON.parse(d)
          if (req.t !== 'files:get') return
          if (typeof req.if_etag === 'string') seenIfEtags.push(req.if_etag)
          const off = Number(req.offset)
          const len = Number(req.length)
          const seen = (stripeGetCounts.get(off) ?? 0) + 1
          stripeGetCounts.set(off, seen)
          childDc.deliver(
            JSON.stringify({
              t: 'files:offer',
              id: req.id,
              name: 'striped.bin',
              size: payload.byteLength,
              offset: off,
              etag: expectedEtag,
            }),
          )
          // Fail stripe 1 (offset > 0) mid-transfer on its first attempt ONLY!
          if (off > 0 && seen === 1) {
            childDc.deliver(payload.slice(off, off + 8192).buffer)
            childDc.close()
            return
          }
          const slice = payload.slice(off, off + len)
          childDc.deliver(slice.buffer)
          childDc.deliver(
            JSON.stringify({
              t: 'files:eof',
              id: req.id,
              bytes: slice.byteLength,
              sha256: sha256Hex(slice),
            }),
          )
        }
        queueMicrotask(() => {
          rig.deliver({
            t: 'rc:file.sdp.answer',
            session_id: msg.session_id,
            child_id: cid,
            transfer_id: msg.transfer_id,
            sdp: 'v=0\r\n',
          })
          childPc.setState('connected')
          childDc.open()
        })
      }
    })

    const dlPromise = rig.rc.downloadFile('/data/striped.bin', 'striped.bin', {
      childConnections: 2,
      sizeHint: payload.byteLength,
    })
    const res = await driveUntilSettled(dlPromise, 200, 100)
    expect(res).toEqual({ name: 'striped.bin', bytes: payload.byteLength })
    // Stripe 0 ran once; stripe 1 failed once then retried and succeeded!
    expect(stripeGetCounts.get(0)).toBe(1)
    expect(stripeGetCounts.get(64 * 1024)).toBe(2)
    expect(seenIfEtags).toEqual([expectedEtag, expectedEtag, expectedEtag])
    expect(writable.closed).toBe(true)
    expect(writable.buf).toEqual(payload)
  })

  it('X14 striped download falls back to single-DC resumable reusing already-open writable when child setup fails', async () => {
    const rig = makeRig()
    await rig.connectSession('69f000000000000000000311')

    const payload = deterministicBytes(100 * 1024, 77)
    const writable = new MemoryWritable()
    const pickerSpy = vi.fn(async () => ({ createWritable: async () => writable }))
    ;(window as unknown as { showSaveFilePicker: unknown }).showSaveFilePicker = pickerSpy

    // Do NOT ack rc:file.child.register so registration times out (15s) -> triggers single-DC fallback!
    rig.control().onSendHook = () => {}

    let parentFallbackServed = false
    rig.files().onSendHook = (data, ch) => {
      if (typeof data !== 'string') return
      const msg = JSON.parse(data)
      if (msg.t !== 'files:get') return
      parentFallbackServed = true
      ch.deliver(
        JSON.stringify({
          t: 'files:offer',
          id: msg.id,
          name: 'fallback-dl.bin',
          size: payload.byteLength,
          offset: 0,
          etag: `${payload.byteLength}:1`,
        }),
      )
      ch.deliver(payload.slice().buffer)
      ch.deliver(
        JSON.stringify({
          t: 'files:eof',
          id: msg.id,
          bytes: payload.byteLength,
          sha256: sha256Hex(payload),
        }),
      )
    }

    const dlPromise = rig.rc.downloadFile('/data/fallback-dl.bin', 'fallback-dl.bin', {
      childConnections: 2,
      sizeHint: payload.byteLength,
    })
    // Advance past the 15s rc:file.child.register.ack timeout so fallback engages!
    const res = await driveUntilSettled(dlPromise, 1_000, 60)
    expect(parentFallbackServed).toBe(true)
    expect(pickerSpy).toHaveBeenCalledTimes(1) // Reused already-open writable — no second file picker!
    expect(res).toEqual({ name: 'fallback-dl.bin', bytes: payload.byteLength })
    expect(writable.closed).toBe(true)
    expect(writable.buf).toEqual(payload)
  })

  it('X14 striped upload retries ONLY the dropped child stripe and completes with SHA-256', async () => {
    const rig = makeRig()
    await rig.connectSession('69f000000000000000000321')

    const payload = deterministicBytes(128 * 1024, 88)
    const expectedSha = sha256Hex(payload)
    const file = new File([payload.buffer as ArrayBuffer], 'x14-up.bin')
    const assembled = new Uint8Array(payload.byteLength)
    const completedStripes = new Set<number>()
    const stripeAttempts = new Map<number, number>()
    let nextChildSeq = 0

    rig.control().onSendHook = (data, ch) => {
      if (typeof data !== 'string') return
      const msg = JSON.parse(data)
      if (msg.t === 'rc:file.child.register') {
        ch.deliver(JSON.stringify({ t: 'rc:file.child.register.ack' }))
      } else if (msg.t === 'rc:file.child.prepare') {
        ch.deliver(JSON.stringify({ t: 'rc:file.child.prepare.ack', child_id: msg.child_id }))
      }
    }

    const childPcQueue: FakePc[] = []
    FakePc.onConstruct = (pc) => childPcQueue.push(pc)

    rig.setOnWsSend((msg) => {
      if (msg.t === 'rc:file.child.reserve') {
        nextChildSeq += 1
        const cid = `69f00000000000000002${nextChildSeq.toString(16).padStart(4, '0')}`
        queueMicrotask(() => {
          rig.deliver({
            t: 'rc:file.child.reserved',
            session_id: msg.session_id,
            transfer_id: msg.transfer_id,
            child_id: cid,
          })
        })
      } else if (msg.t === 'rc:file.sdp.offer') {
        const cid = String(msg.child_id)
        const childPc = childPcQueue.shift()!
        const childDc = childPc.channels.find((c) => c.label === 'files')!
        let curStripe: { id: string; stripe_id: string; idx: number; offset: number; length: number; written: number } | null = null
        childDc.onSendHook = (d) => {
          if (typeof d === 'string') {
            const m = JSON.parse(d)
            if (m.t === 'files:upload.begin') {
              const seen = (stripeAttempts.get(m.stripe_index) ?? 0) + 1
              stripeAttempts.set(m.stripe_index, seen)
              curStripe = {
                id: m.id,
                stripe_id: m.stripe_id,
                idx: m.stripe_index,
                offset: m.offset,
                length: m.length,
                written: 0,
              }
              childDc.deliver(
                JSON.stringify({
                  t: 'files:upload.credit',
                  id: m.id,
                  stripe_id: m.stripe_id,
                  acked_bytes: 0,
                  credit_bytes: m.length,
                  chunk_bytes: 16 * 1024,
                  window_halvings: 0,
                }),
              )
            } else if (m.t === 'files:upload.eof' && curStripe) {
              completedStripes.add(curStripe.idx)
              if (completedStripes.size === 2) {
                childDc.deliver(
                  JSON.stringify({
                    t: 'files:upload.complete',
                    id: curStripe.id,
                    path: '/tmp/x14-up.bin',
                    bytes: assembled.byteLength,
                    sha256: sha256Hex(assembled),
                  }),
                )
              } else {
                childDc.deliver(
                  JSON.stringify({
                    t: 'files:upload.stripe_done',
                    id: curStripe.id,
                    stripe_id: curStripe.stripe_id,
                    bytes: curStripe.written,
                  }),
                )
              }
            }
            return
          }
          if (!curStripe) return
          const bytes = new Uint8Array(d as ArrayBuffer)
          assembled.set(bytes, curStripe.offset + curStripe.written)
          curStripe.written += bytes.byteLength
          // Drop stripe 1 mid-upload on its first attempt!
          if (curStripe.idx === 1 && stripeAttempts.get(1) === 1 && curStripe.written >= 16 * 1024) {
            childDc.close()
          }
        }
        queueMicrotask(() => {
          rig.deliver({
            t: 'rc:file.sdp.answer',
            session_id: msg.session_id,
            child_id: cid,
            transfer_id: msg.transfer_id,
            sdp: 'v=0\r\n',
          })
          childPc.setState('connected')
          childDc.open()
        })
      }
    })

    const uploadPromise = rig.rc.uploadFiles([file], { childConnections: 2 })
    const [res] = await driveUntilSettled(uploadPromise, 200, 100)
    expect(res).toEqual({
      ok: true,
      name: 'x14-up.bin',
      path: '/tmp/x14-up.bin',
      bytes: payload.byteLength,
    })
    expect(stripeAttempts.get(0)).toBe(1)
    expect(stripeAttempts.get(1)).toBe(2)
    expect(sha256Hex(assembled)).toBe(expectedSha)
  })

  it('X14 striped upload never falls back silently when explicitly revoked', async () => {
    const rig = makeRig()
    await rig.connectSession('69f000000000000000000331')

    const payload = deterministicBytes(128 * 1024, 99)
    const file = new File([payload.buffer as ArrayBuffer], 'revoked.bin')
    let parentSingleDcCalled = false
    rig.files().onSendHook = () => {
      parentSingleDcCalled = true
    }

    rig.control().onSendHook = (data, ch) => {
      if (typeof data !== 'string') return
      const msg = JSON.parse(data)
      if (msg.t === 'rc:file.child.register') {
        ch.deliver(JSON.stringify({ t: 'rc:file.child.register.ack' }))
      } else if (msg.t === 'rc:file.child.prepare') {
        queueMicrotask(() => {
          rig.deliver({
            t: 'rc:file.child.revoke',
            session_id: '69f000000000000000000331',
            reason: 'policy revoked',
          })
        })
      }
    }
    let revSeq = 0
    rig.setOnWsSend((msg) => {
      if (msg.t === 'rc:file.child.reserve') {
        revSeq += 1
        const cid = `child-rev-${revSeq}`
        queueMicrotask(() => {
          rig.deliver({
            t: 'rc:file.child.reserved',
            session_id: msg.session_id,
            transfer_id: msg.transfer_id,
            child_id: cid,
          })
        })
      }
    })

    const uploadPromise = rig.rc.uploadFiles([file], { childConnections: 2 })
    const [res] = await driveUntilSettled(uploadPromise, 200, 50)
    expect(res!.ok).toBe(false)
    expect(parentSingleDcCalled).toBe(false)
  })

  it('single-DC upload restarts cleanly from 0 when agent reports corrupt prefix_sha256', async () => {
    const rig = makeRig()
    await rig.connectSession('69f000000000000000000341')

    const payload = deterministicBytes(128 * 1024, 105)
    const file = new File([payload.buffer as ArrayBuffer], 'bad-prefix.bin')
    const beginIds: string[] = []
    let buf = new Uint8Array(0)
    let droppedOnce = false
    let sawCancel = false

    const attachAgentHandler = (ch: FakeChannel) => {
      ch.onSendHook = (data) => {
        if (typeof data === 'string') {
          const msg = JSON.parse(data)
          if (msg.t === 'files:begin') {
            beginIds.push(msg.id)
            buf = new Uint8Array(0)
            ch.deliver(JSON.stringify({ t: 'files:accepted', id: msg.id, path: '/tmp/bad-prefix.bin' }))
          } else if (msg.t === 'files:cancel') {
            sawCancel = true
          } else if (msg.t === 'files:resume') {
            // Return an intentionally wrong prefix_sha256 -> browser MUST reject partial & restart from 0!
            ch.deliver(
              JSON.stringify({
                t: 'files:resumed',
                id: msg.id,
                accepted_offset: 64 * 1024,
                prefix_sha256: 'a'.repeat(64),
              }),
            )
          } else if (msg.t === 'files:end') {
            ch.deliver(
              JSON.stringify({
                t: 'files:complete',
                id: msg.id,
                path: '/tmp/bad-prefix.bin',
                bytes: buf.byteLength,
                sha256: sha256Hex(buf),
              }),
            )
          }
          return
        }
        buf = concatChunks([buf, new Uint8Array(data as ArrayBuffer)])
        ch.deliver(
          JSON.stringify({
            t: 'files:progress',
            id: beginIds[beginIds.length - 1],
            bytes: buf.byteLength,
          }),
        )
        if (!droppedOnce && buf.byteLength >= 64 * 1024) {
          droppedOnce = true
          queueMicrotask(() => {
            void rig.simulateReconnect('69f000000000000000000342', attachAgentHandler)
          })
        }
      }
    }

    attachAgentHandler(rig.files())
    const uploadPromise = rig.rc.uploadFiles([file], { childConnections: 0 })
    for (let i = 0; i < 40; i += 1) {
      await vi.advanceTimersByTimeAsync(200)
      await flushMicrotasks()
    }
    const [res] = await uploadPromise
    expect(sawCancel).toBe(true)
    expect(beginIds.length).toBe(2)
    expect(res).toEqual({
      ok: true,
      name: 'bad-prefix.bin',
      path: '/tmp/bad-prefix.bin',
      bytes: payload.byteLength,
    })
    expect(buf).toEqual(payload)
  })

  it('cancelUpload during reconnecting state settles cleanly without hanging', async () => {
    const rig = makeRig()
    await rig.connectSession('69f000000000000000000351')

    const payload = deterministicBytes(128 * 1024, 106)
    const file = new File([payload.buffer as ArrayBuffer], 'cancel-up.bin')
    let curId = ''
    rig.files().onSendHook = (data, ch) => {
      if (typeof data === 'string') {
        const msg = JSON.parse(data)
        if (msg.t === 'files:begin') {
          curId = msg.id
          ch.deliver(JSON.stringify({ t: 'files:accepted', id: curId, path: '/tmp/cancel-up.bin' }))
        }
        return
      }
      ch.deliver(JSON.stringify({ t: 'files:progress', id: curId, bytes: 64 * 1024 }))
      ch.close()
    }

    const uploadPromise = rig.rc.uploadFiles([file], { childConnections: 0 })
    await vi.advanceTimersByTimeAsync(200)
    await flushMicrotasks()

    const row = rig.rc.transfers.value.find((t) => t.name === 'cancel-up.bin')
    expect(row).toBeDefined()
    expect(row!.status).toBe('reconnecting')

    rig.rc.cancelUpload(row!.id)
    const [res] = await uploadPromise
    expect(res!.ok).toBe(false)
    if (!res!.ok) {
      expect(res!.error).toMatch(/cancelled/i)
    }
    expect(rig.rc.transfers.value.find((t) => t.id === row!.id)?.status).toBe('cancelled')
  })

  it('explicit disconnect() during upload reconnect backoff settles immediately and never resumes on a new agent', async () => {
    const rig = makeRig()
    await rig.connectSession('69f000000000000000000361')

    const payload = deterministicBytes(128 * 1024, 111)
    const file = new File([payload.buffer as ArrayBuffer], 'switch-agent.bin')
    let curId = ''
    rig.files().onSendHook = (data, ch) => {
      if (typeof data === 'string') {
        const msg = JSON.parse(data)
        if (msg.t === 'files:begin') {
          curId = msg.id
          ch.deliver(JSON.stringify({ t: 'files:accepted', id: curId, path: '/tmp/switch-agent.bin' }))
        }
        return
      }
      ch.deliver(JSON.stringify({ t: 'files:progress', id: curId, bytes: 32 * 1024 }))
      ch.close()
    }

    const uploadPromise = rig.rc.uploadFiles([file], { childConnections: 0 })
    await vi.advanceTimersByTimeAsync(100)
    await flushMicrotasks()

    // Explicit disconnect while upload is in pending-resume backoff!
    rig.rc.disconnect()
    const [res] = await driveUntilSettled(uploadPromise, 100, 10)
    expect(res!.ok).toBe(false)
    if (!res!.ok) {
      expect(res!.error).toMatch(/disconnected/i)
    }
  })

  it('DC close AFTER files:eof while local writable.close() is pending still completes cleanly', async () => {
    const rig = makeRig()
    await rig.connectSession('69f000000000000000000371')

    const payload = deterministicBytes(48 * 1024, 112)
    let releaseClose: (() => void) | null = null
    const slowWritable = new MemoryWritable()
    const origClose = slowWritable.close.bind(slowWritable)
    slowWritable.close = async () => {
      await new Promise<void>((r) => {
        releaseClose = r
      })
      await origClose()
    }
    ;(window as unknown as { showSaveFilePicker: unknown }).showSaveFilePicker = vi.fn(async () => ({
      createWritable: async () => slowWritable,
    }))

    rig.files().onSendHook = (data, ch) => {
      if (typeof data !== 'string') return
      const msg = JSON.parse(data)
      if (msg.t !== 'files:get') return
      ch.deliver(
        JSON.stringify({
          t: 'files:offer',
          id: msg.id,
          name: 'slow-close.bin',
          size: payload.byteLength,
          offset: 0,
          etag: `${payload.byteLength}:9`,
        }),
      )
      ch.deliver(payload.slice().buffer)
      ch.deliver(
        JSON.stringify({
          t: 'files:eof',
          id: msg.id,
          bytes: payload.byteLength,
          sha256: sha256Hex(payload),
        }),
      )
      // Immediately drop the DC right after files:eof while writable.close() is still pending!
      ch.close()
    }

    const dlPromise = rig.rc.downloadFile('/data/slow-close.bin', 'slow-close.bin', {
      childConnections: 0,
    })
    await flushMicrotasks()
    expect(releaseClose).not.toBeNull()
    releaseClose!()
    const res = await driveUntilSettled(dlPromise, 100, 10)
    expect(res).toEqual({ name: 'slow-close.bin', bytes: payload.byteLength })
    expect(slowWritable.aborted).toBe(false)
    expect(slowWritable.closed).toBe(true)
    expect(slowWritable.buf).toEqual(payload)
  })

  it('malformed non-64-hex sha256 on files:eof fails closed instead of skipping verification', async () => {
    const rig = makeRig()
    await rig.connectSession('69f000000000000000000381')

    const payload = deterministicBytes(32 * 1024, 113)
    const writable = new MemoryWritable()
    ;(window as unknown as { showSaveFilePicker: unknown }).showSaveFilePicker = vi.fn(async () => ({
      createWritable: async () => writable,
    }))

    rig.files().onSendHook = (data, ch) => {
      if (typeof data !== 'string') return
      const msg = JSON.parse(data)
      if (msg.t !== 'files:get') return
      ch.deliver(
        JSON.stringify({
          t: 'files:offer',
          id: msg.id,
          name: 'bad-sha.bin',
          size: payload.byteLength,
          offset: 0,
          etag: `${payload.byteLength}:10`,
        }),
      )
      ch.deliver(payload.slice().buffer)
      ch.deliver(
        JSON.stringify({
          t: 'files:eof',
          id: msg.id,
          bytes: payload.byteLength,
          sha256: 'not-a-valid-hex-digest',
        }),
      )
    }

    const dlPromise = rig.rc.downloadFile('/data/bad-sha.bin', 'bad-sha.bin', {
      childConnections: 0,
    })
    await expect(driveUntilSettled(dlPromise, 100, 10)).rejects.toThrow(/malformed digest/i)
    expect(writable.aborted).toBe(true)
  })

  it('X14 stream download exceeding 128 MiB streams in bounded 16 MiB disk-drained windows without X14 children', async () => {
    const rig = makeRig()
    await rig.connectSession('69f000000000000000000391')

    let maxInFlightWrites = 0
    let activeWrites = 0
    let writeCalls = 0
    const writable = new MemoryWritable()
    const origWrite = writable.write.bind(writable)
    writable.write = async (data) => {
      activeWrites += 1
      writeCalls += 1
      maxInFlightWrites = Math.max(maxInFlightWrites, activeWrites)
      await Promise.resolve()
      await origWrite(data)
      activeWrites -= 1
    }
    ;(window as unknown as { showSaveFilePicker: unknown }).showSaveFilePicker = vi.fn(async () => ({
      createWritable: async () => writable,
    }))

    let sawReserve = false
    rig.setOnWsSend((msg) => {
      if (msg.t === 'rc:file.child.reserve') sawReserve = true
    })

    const windowRequests: Array<{ offset: number; length: number; if_etag?: string }> = []
    const totalFakeSize = 136 * 1024 * 1024 // 136 MiB (> 128 MiB -> 9 windows of <= 16 MiB)
    rig.files().onSendHook = (data, ch) => {
      if (typeof data !== 'string') return
      const req = JSON.parse(data)
      if (req.t === 'files:get' && req.length === 0) {
        ch.deliver(
          JSON.stringify({
            t: 'files:offer',
            id: req.id,
            name: 'huge.iso',
            size: totalFakeSize,
            offset: 0,
            etag: `${totalFakeSize}:1`,
          }),
        )
        ch.deliver(JSON.stringify({ t: 'files:eof', id: req.id, bytes: 0 }))
      } else if (req.t === 'files:get' && typeof req.length === 'number' && req.length > 0) {
        windowRequests.push({ offset: req.offset, length: req.length, if_etag: req.if_etag })
        // For fast unit execution, deliver a single zero-filled buffer of the requested window length
        // and verify the next window is NOT requested until the previous window drained to disk!
        const winBuf = new Uint8Array(req.length)
        ch.deliver(
          JSON.stringify({
            t: 'files:offer',
            id: req.id,
            name: 'huge.iso',
            size: totalFakeSize,
            offset: req.offset,
            etag: `${totalFakeSize}:1`,
          }),
        )
        ch.deliver(winBuf.buffer)
        ch.deliver(
          JSON.stringify({
            t: 'files:eof',
            id: req.id,
            bytes: winBuf.byteLength,
          }),
        )
      }
    }

    const dlPromise = rig.rc.downloadFile('/data/huge.iso', 'huge.iso', {
      childConnections: 4,
    })
    const res = await driveUntilSettled(dlPromise, 50, 60)
    expect(sawReserve).toBe(false)
    expect(windowRequests.length).toBe(9)
    expect(windowRequests[0]).toEqual({ offset: 0, length: 16 * 1024 * 1024, if_etag: `${totalFakeSize}:1` })
    expect(windowRequests[8]).toEqual({ offset: 128 * 1024 * 1024, length: 8 * 1024 * 1024, if_etag: `${totalFakeSize}:1` })
    expect(writeCalls).toBe(9)
    expect(maxInFlightWrites).toBe(1)
    expect(writable.closed).toBe(true)
    expect(res).toEqual({ name: 'huge.iso', bytes: totalFakeSize })
  })

  it('explicit JSON null sha256 on files:eof fails closed instead of skipping verification', async () => {
    const rig = makeRig()
    await rig.connectSession('69f000000000000000000392')

    const payload = deterministicBytes(16 * 1024, 115)
    const writable = new MemoryWritable()
    ;(window as unknown as { showSaveFilePicker: unknown }).showSaveFilePicker = vi.fn(async () => ({
      createWritable: async () => writable,
    }))

    rig.files().onSendHook = (data, ch) => {
      if (typeof data !== 'string') return
      const msg = JSON.parse(data)
      if (msg.t !== 'files:get') return
      ch.deliver(
        JSON.stringify({
          t: 'files:offer',
          id: msg.id,
          name: 'null-sha.bin',
          size: payload.byteLength,
          offset: 0,
          etag: `${payload.byteLength}:11`,
        }),
      )
      ch.deliver(payload.slice().buffer)
      ch.deliver(
        JSON.stringify({
          t: 'files:eof',
          id: msg.id,
          bytes: payload.byteLength,
          sha256: null,
        }),
      )
    }

    const dlPromise = rig.rc.downloadFile('/data/null-sha.bin', 'null-sha.bin', {
      childConnections: 0,
    })
    await expect(driveUntilSettled(dlPromise, 100, 10)).rejects.toThrow(/malformed digest/i)
    expect(writable.aborted).toBe(true)
  })

  it('redundant connect() while already connected does NOT cancel an active upload', async () => {
    const rig = makeRig()
    await rig.connectSession('69f000000000000000000393')

    const payload = deterministicBytes(64 * 1024, 116)
    const file = new File([payload.buffer as ArrayBuffer], 'keep-alive.bin')
    let received = new Uint8Array(0)
    let curId = ''
    rig.files().onSendHook = (data, ch) => {
      if (typeof data === 'string') {
        const msg = JSON.parse(data)
        if (msg.t === 'files:begin') {
          curId = msg.id
          ch.deliver(JSON.stringify({ t: 'files:accepted', id: curId, path: '/tmp/keep-alive.bin' }))
        } else if (msg.t === 'files:end') {
          ch.deliver(
            JSON.stringify({
              t: 'files:complete',
              id: msg.id,
              path: '/tmp/keep-alive.bin',
              bytes: received.byteLength,
              sha256: sha256Hex(received),
            }),
          )
        }
        return
      }
      received = concatChunks([received, new Uint8Array(data as ArrayBuffer)])
    }

    const uploadPromise = rig.rc.uploadFiles([file], { childConnections: 0 })
    // Call redundant connect() while connected and uploading — must be a no-op!
    await rig.rc.connect(AGENT_ID, 'VIEW | INPUT | FILES')
    const [res] = await driveUntilSettled(uploadPromise, 100, 20)
    expect(res).toEqual({
      ok: true,
      name: 'keep-alive.bin',
      path: '/tmp/keep-alive.bin',
      bytes: payload.byteLength,
    })
  })

  it('switching session while showSaveFilePicker is open aborts writable and never sends files:get to new device', async () => {
    const rig = makeRig()
    await rig.connectSession('69f000000000000000000394')

    const writable = new MemoryWritable()
    let resolvePicker!: (v: { createWritable: () => Promise<MemoryWritable> }) => void
    ;(window as unknown as { showSaveFilePicker: unknown }).showSaveFilePicker = vi.fn(
      () =>
        new Promise((resolve) => {
          resolvePicker = resolve
        }),
    )

    let sentFilesGetAfterSwitch = false
    const dlPromise = rig.rc.downloadFile('/secret/host-a.key', 'host-a.key', {
      childConnections: 0,
    })
    await flushMicrotasks()

    // Disconnect and switch to a different session while save picker is still open!
    rig.rc.disconnect()
    await rig.connectSession('69f000000000000000000395')
    rig.files().onSendHook = (data) => {
      if (typeof data === 'string' && JSON.parse(data).t === 'files:get') {
        sentFilesGetAfterSwitch = true
      }
    }

    resolvePicker({ createWritable: async () => writable })
    await expect(driveUntilSettled(dlPromise, 50, 10)).rejects.toThrow(/session changed/i)
    expect(sentFilesGetAfterSwitch).toBe(false)
    expect(writable.aborted).toBe(true)
  })

  it('ranged download rollback against 0.5.0 peer omitting offer.offset cancels and restarts cleanly from 0', async () => {
    const rig = makeRig()
    await rig.connectSession('69f000000000000000000396')

    const payload = deterministicBytes(96 * 1024, 117)
    const writable = new MemoryWritable()
    ;(window as unknown as { showSaveFilePicker: unknown }).showSaveFilePicker = vi.fn(async () => ({
      createWritable: async () => writable,
    }))

    let droppedOnce = false
    let sawCancel = false
    const seenGets: Array<{ id: string; offset?: number }> = []
    const attach = (ch: FakeChannel, legacyNoOffset: boolean) => {
      ch.onSendHook = (data) => {
        if (typeof data !== 'string') return
        const msg = JSON.parse(data)
        if (msg.t === 'files:cancel') {
          sawCancel = true
          return
        }
        if (msg.t !== 'files:get') return
        seenGets.push({ id: msg.id, offset: msg.offset })
        if (!droppedOnce) {
          droppedOnce = true
          ch.deliver(
            JSON.stringify({
              t: 'files:offer',
              id: msg.id,
              name: 'rollback.bin',
              size: payload.byteLength,
              offset: 0,
              etag: `${payload.byteLength}:1`,
            }),
          )
          ch.deliver(payload.slice(0, 32 * 1024).buffer)
          queueMicrotask(() => {
            void rig.simulateReconnect('69f000000000000000000397', (nextCh) => attach(nextCh, true))
          })
          return
        }
        if (legacyNoOffset && msg.offset && msg.offset > 0) {
          // Simulate 0.5.0 agent that ignores `offset` and omits `offer.offset`!
          ch.deliver(
            JSON.stringify({
              t: 'files:offer',
              id: msg.id,
              name: 'rollback.bin',
              size: payload.byteLength,
            }),
          )
          return
        }
        // Clean full-GET restart from offset 0
        ch.deliver(
          JSON.stringify({
            t: 'files:offer',
            id: msg.id,
            name: 'rollback.bin',
            size: payload.byteLength,
          }),
        )
        ch.deliver(payload.slice().buffer)
        ch.deliver(
          JSON.stringify({
            t: 'files:eof',
            id: msg.id,
            bytes: payload.byteLength,
          }),
        )
      }
    }

    attach(rig.files(), false)
    const dlPromise = rig.rc.downloadFile('/data/rollback.bin', 'rollback.bin', {
      childConnections: 0,
    })
    const res = await driveUntilSettled(dlPromise, 200, 80)
    expect(sawCancel).toBe(true)
    expect(seenGets.length).toBeGreaterThanOrEqual(3)
    expect(seenGets[seenGets.length - 1]!.offset).toBeUndefined()
    expect(res).toEqual({ name: 'rollback.bin', bytes: payload.byteLength })
    expect(writable.buf).toEqual(payload)
    expect(writable.closed).toBe(true)
  })

  it('R3: X14 child download rejects data before files:offer and falls back cleanly', async () => {
    const rig = makeRig()
    await rig.connectSession('69f000000000000000000398')

    const payload = deterministicBytes(64 * 1024, 211)
    const writable = new MemoryWritable()
    ;(window as unknown as { showSaveFilePicker: unknown }).showSaveFilePicker = vi.fn(async () => ({
      createWritable: async () => writable,
    }))

    rig.control().onSendHook = (data, ch) => {
      if (typeof data !== 'string') return
      const msg = JSON.parse(data)
      if (msg.t === 'rc:file.child.register') {
        ch.deliver(JSON.stringify({ t: 'rc:file.child.register.ack' }))
      } else if (msg.t === 'rc:file.child.prepare') {
        ch.deliver(JSON.stringify({ t: 'rc:file.child.prepare.ack', child_id: msg.child_id }))
      }
    }

    const childPcQueue: FakePc[] = []
    FakePc.onConstruct = (pc) => childPcQueue.push(pc)
    let childSeq = 0
    try {
      rig.setOnWsSend((m) => {
        if (m.t === 'rc:file.child.reserve') {
          childSeq += 1
          const cid = `69f00000000000000009${childSeq.toString(16).padStart(4, '0')}`
          queueMicrotask(() => {
            rig.deliver({
              t: 'rc:file.child.reserved',
              session_id: m.session_id,
              transfer_id: m.transfer_id,
              child_id: cid,
            })
          })
        } else if (m.t === 'rc:file.sdp.offer') {
          const childPc = childPcQueue.shift()!
          const childDc = childPc.channels.find((c) => c.label === 'files')!
          childDc.onSendHook = (d) => {
            if (typeof d === 'string' && JSON.parse(d).t === 'files:get') {
              // Deliver binary data WITHOUT sending `files:offer` first!
              childDc.deliver(payload.slice(0, 4096).buffer)
            }
          }
          queueMicrotask(() => {
            rig.deliver({
              t: 'rc:file.sdp.answer',
              session_id: m.session_id,
              child_id: m.child_id,
              transfer_id: m.transfer_id,
              sdp: 'v=0\r\n',
            })
            childPc.setState('connected')
            childDc.open()
          })
        }
      })

      const expectedEtag = `${payload.byteLength}:99`
      rig.files().onSendHook = (data, ch) => {
        if (typeof data !== 'string') return
        const msg = JSON.parse(data)
        if (msg.t !== 'files:get') return
        if (msg.length === 0) {
          ch.deliver(
            JSON.stringify({
              t: 'files:offer',
              id: msg.id,
              name: 'strict.bin',
              size: payload.byteLength,
              offset: 0,
              etag: expectedEtag,
            }),
          )
          ch.deliver(
            JSON.stringify({
              t: 'files:eof',
              id: msg.id,
              bytes: 0,
              sha256: sha256Hex(new Uint8Array(0)),
            }),
          )
          return
        }
        // Fallback single-DC full GET
        ch.deliver(
          JSON.stringify({
            t: 'files:offer',
            id: msg.id,
            name: 'strict.bin',
            size: payload.byteLength,
            offset: 0,
            etag: expectedEtag,
          }),
        )
        ch.deliver(payload.slice().buffer)
        ch.deliver(
          JSON.stringify({
            t: 'files:eof',
            id: msg.id,
            bytes: payload.byteLength,
            sha256: sha256Hex(payload),
          }),
        )
      }

      const dlPromise = rig.rc.downloadFile('/data/strict.bin', 'strict.bin', {
        childConnections: 2,
        sizeHint: payload.byteLength,
      })
      const res = await driveUntilSettled(dlPromise, 250, 100)
      expect(res).toEqual({ name: 'strict.bin', bytes: payload.byteLength })
      expect(writable.buf).toEqual(payload)
      expect(writable.closed).toBe(true)
    } finally {
      FakePc.onConstruct = null
    }
  })

  it('R4 N3: automatic reconnect teardown with async RTCDataChannel.onclose wakes pending download cleanly', async () => {
    const rig = makeRig()
    await rig.connectSession('69f000000000000000000401')

    const payload = deterministicBytes(128 * 1024, 91)
    const splitAt = 64 * 1024
    const etag = `${payload.byteLength}:1700000401`
    const writable = new MemoryWritable()
    ;(window as unknown as { showSaveFilePicker: unknown }).showSaveFilePicker = vi.fn(async () => ({
      createWritable: async () => writable,
    }))

    // Mirror real W3C browser RTCDataChannel.close(): onclose fires asynchronously
    // AFTER teardown() has synchronously deleted `channels.files`!
    rig.files().asyncClose = true

    let getCount = 0
    const attachHandler = (ch: FakeChannel) => {
      ch.onSendHook = (data) => {
        if (typeof data !== 'string') return
        const msg = JSON.parse(data)
        if (msg.t !== 'files:get') return
        getCount += 1
        if (getCount === 1) {
          ch.deliver(
            JSON.stringify({
              t: 'files:offer',
              id: msg.id,
              name: 'async-close.bin',
              size: payload.byteLength,
              offset: 0,
              etag,
            }),
          )
          ch.deliver(payload.subarray(0, splitAt).slice().buffer)
          // Trigger automatic reconnect via PC 'failed' WITHOUT manually calling
          // files.close() first — teardown() owns closing the channel!
          queueMicrotask(() => {
            rig.pc().setState('failed')
            void (async () => {
              const prevLen = FakePc.all.length
              for (let i = 0; i < 30; i += 1) {
                await vi.advanceTimersByTimeAsync(250)
                if (rig.sent.filter((m) => m.t === 'rc:session.request').length >= 2) break
              }
              const nextSid = '69f000000000000000000402'
              rig.deliver({
                t: 'rc:session.created',
                session_id: nextSid,
                agent_id: AGENT_ID,
                permissions: 'VIEW | INPUT | FILES',
              })
              rig.deliver({ t: 'rc:ready', session_id: nextSid })
              await vi.advanceTimersByTimeAsync(10)
              rig.deliver({ t: 'rc:sdp.answer', session_id: nextSid, sdp: 'v=0\r\n' })
              await vi.advanceTimersByTimeAsync(10)
              expect(FakePc.all.length).toBeGreaterThan(prevLen)
              attachHandler(rig.files())
              rig.pc().setState('connected')
              rig.control().open()
              rig.files().open()
            })()
          })
        } else {
          expect(msg.offset).toBe(splitAt)
          expect(msg.if_etag).toBe(etag)
          const tail = payload.subarray(splitAt)
          ch.deliver(
            JSON.stringify({
              t: 'files:offer',
              id: msg.id,
              name: 'async-close.bin',
              size: payload.byteLength,
              offset: splitAt,
              etag,
            }),
          )
          ch.deliver(tail.slice().buffer)
          ch.deliver(
            JSON.stringify({
              t: 'files:eof',
              id: msg.id,
              bytes: tail.byteLength,
              sha256: sha256Hex(tail),
            }),
          )
        }
      }
    }

    attachHandler(rig.files())
    const dlPromise = rig.rc.downloadFile('/data/async-close.bin', 'async-close.bin', {
      childConnections: 0,
    })
    const res = await driveUntilSettled(dlPromise, 120, 100)
    expect(getCount).toBe(2)
    expect(res).toEqual({ name: 'async-close.bin', bytes: payload.byteLength })
    expect(writable.buf).toEqual(payload)
    expect(writable.closed).toBe(true)
  })

  it('R4 N5: X14 healthy original upload ignores late in-flight files:upload.credit after local EOF', async () => {
    const rig = makeRig()
    const sid = '69f000000000000000000411'
    await rig.connectSession(sid)

    const payload = deterministicBytes(128 * 1024, 92)
    const fullSha = sha256Hex(payload)
    const file = new File([payload.buffer as ArrayBuffer], 'healthy-late-credit.bin')

    const childPcs: FakePc[] = []
    FakePc.onConstruct = (pc) => {
      childPcs.push(pc)
    }
    try {
      rig.control().onSendHook = (data, ch) => {
        if (typeof data !== 'string') return
        const msg = JSON.parse(data)
        if (msg.t === 'rc:file.child.register') {
          ch.deliver(JSON.stringify({ t: 'rc:file.child.register.ack' }))
        } else if (msg.t === 'rc:file.child.prepare') {
          ch.deliver(JSON.stringify({ t: 'rc:file.child.prepare.ack', child_id: msg.child_id }))
        }
      }

      let childSeq = 0
      const eofChannels: Array<{ dc: FakeChannel; id: string; stripeId: string; bytes: number }> = []

      rig.setOnWsSend((m) => {
        if (m.t === 'rc:file.child.reserve') {
          childSeq += 1
          const childId = `69f00000000000000004${childSeq.toString(16).padStart(4, '0')}`
          queueMicrotask(() => {
            rig.deliver({
              t: 'rc:file.child.reserved',
              session_id: sid,
              transfer_id: m.transfer_id,
              child_id: childId,
            })
          })
        } else if (m.t === 'rc:file.sdp.offer') {
          const childPc = childPcs.shift()!
          const childDc = childPc.channels.find((c) => c.label === 'files')!
          let stripeMeta: { id: string; stripeId: string; length: number } | null = null
          childDc.onSendHook = (d) => {
            if (typeof d !== 'string') return
            const ctrl = JSON.parse(d)
            if (ctrl.t === 'files:upload.begin') {
              stripeMeta = { id: ctrl.id, stripeId: ctrl.stripe_id, length: ctrl.length }
              childDc.deliver(
                JSON.stringify({
                  t: 'files:upload.credit',
                  id: ctrl.id,
                  stripe_id: ctrl.stripe_id,
                  acked_bytes: 0,
                  credit_bytes: ctrl.length,
                  chunk_bytes: 16 * 1024,
                  window_halvings: 0,
                }),
              )
            } else if (ctrl.t === 'files:upload.eof' && stripeMeta) {
              eofChannels.push({
                dc: childDc,
                id: ctrl.id,
                stripeId: ctrl.stripe_id,
                bytes: ctrl.bytes,
              })
              if (eofChannels.length === 2) {
                // Inject a legitimate late in-flight credit replenishment on stripe 0
                // AFTER both stripes already sent local EOF, THEN deliver stripe_done + complete!
                const first = eofChannels[0]!
                const second = eofChannels[1]!
                first.dc.deliver(
                  JSON.stringify({
                    t: 'files:upload.credit',
                    id: first.id,
                    stripe_id: first.stripeId,
                    acked_bytes: Math.floor(first.bytes / 2),
                    credit_bytes: first.bytes,
                    chunk_bytes: 16 * 1024,
                    window_halvings: 0,
                  }),
                )
                first.dc.deliver(
                  JSON.stringify({
                    t: 'files:upload.stripe_done',
                    id: first.id,
                    stripe_id: first.stripeId,
                    bytes: first.bytes,
                  }),
                )
                second.dc.deliver(
                  JSON.stringify({
                    t: 'files:upload.complete',
                    id: second.id,
                    path: '/tmp/healthy-late-credit.bin',
                    bytes: payload.byteLength,
                    sha256: fullSha,
                  }),
                )
              }
            }
          }
          queueMicrotask(() => {
            rig.deliver({
              t: 'rc:file.sdp.answer',
              session_id: sid,
              child_id: m.child_id,
              transfer_id: m.transfer_id,
              sdp: 'v=0\r\n',
            })
            childPc.setState('connected')
            childDc.open()
          })
        }
      })

      const upPromise = rig.rc.uploadFile(file, { childConnections: 2 })
      const res = await driveUntilSettled(upPromise, 200, 100)
      expect(res.bytes).toBe(payload.byteLength)
      expect(res.path).toBe('/tmp/healthy-late-credit.bin')
    } finally {
      FakePc.onConstruct = null
    }
  })

  it('R4 N2: overlapping duplicate rc:sdp.answer for the same PeerConnection is ignored', async () => {
    const rig = makeRig()
    const sid = '69f000000000000000000421'
    const setRemoteSpy = vi.spyOn(FakePc.prototype, 'setRemoteDescription')
    try {
      await rig.rc.connect(AGENT_ID, 'VIEW | INPUT | FILES')
      rig.deliver({
        t: 'rc:session.created',
        session_id: sid,
        agent_id: AGENT_ID,
        permissions: 'VIEW | INPUT | FILES',
      })
      rig.deliver({ t: 'rc:ready', session_id: sid })
      await vi.advanceTimersByTimeAsync(10)
      rig.deliver({ t: 'rc:sdp.answer', session_id: sid, sdp: 'v=0\r\n' })
      rig.deliver({ t: 'rc:sdp.answer', session_id: sid, sdp: 'v=0\r\na=injected\r\n' })
      await vi.advanceTimersByTimeAsync(10)
      expect(setRemoteSpy).toHaveBeenCalledTimes(1)
    } finally {
      setRemoteSpy.mockRestore()
    }
  })
})
