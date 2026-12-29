// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { createVuetify } from 'vuetify'
import * as components from 'vuetify/components'
import * as directives from 'vuetify/directives'
import { createMemoryHistory, createRouter } from 'vue-router'
import {
  IncrementalReplaySanitizer,
  sanitizeReplayOutput,
  stripAnsiToPlainText,
} from '@/components/terminal/replaySanitizer'
import {
  buildRecordingHandshakeTranscript,
  buildSessionHandshakeTranscript,
  CipherDirection,
  decodeCipherPayloadBody,
  encodeCipherPayloadBody,
  fromStandardBase64,
  RECORDING_E2EE_INFO_PREFIX,
  RECORDING_E2EE_NONCE_PREFIX,
  SESSION_E2EE_INFO_C2S_PREFIX,
  SESSION_E2EE_INFO_S2C_PREFIX,
  SESSION_E2EE_NONCE_C2S_PREFIX,
  SESSION_E2EE_NONCE_S2C_PREFIX,
  sessionE2eeModeByte,
  toStandardBase64,
  uuidStringToBytes,
  type CipherHandshakePayload,
} from '@/components/terminal/sessionE2ee'
import {
  bytesToUuid,
  decodeMhssFrame,
  encodeMhssFrame,
  StreamFrameKind,
  WebTerminalStreamManager,
} from '@/components/terminal/terminalStreamManager'
import {
  adaptDirectorySessionRow,
  adaptExecJobDetail,
  adaptExecJobList,
  adaptSnippetList,
  applyExecSseEventToJob,
  buildSessionStreamWsUrl,
  exportDirectoryRecording,
  getDirectoryRecordingEvents,
  searchDirectorySessions,
  streamFleetExecJobOutput,
  toServerCreateExecJobPayload,
  type WebExecSseEvent,
  type WebTerminalSession,
} from '@/api/terminal'
import { toBase64Url } from '@/utils/extauth'
import TerminalExecStudio from '@/components/terminal/TerminalExecStudio.vue'
import TerminalHub from '@/views/terminal/TerminalHub.vue'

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

function concatBytes(...parts: Uint8Array[]): Uint8Array<ArrayBuffer> {
  const total = parts.reduce((sum, p) => sum + p.byteLength, 0)
  const out = new Uint8Array(total)
  let off = 0
  for (const p of parts) {
    out.set(p, off)
    off += p.byteLength
  }
  return out
}

function u64Be(n: bigint): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(8)
  new DataView(out.buffer).setBigUint64(0, n, false)
  return out
}

async function createMockAgentDeviceIdentity() {
  const pair = (await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, [
    'sign',
    'verify',
  ])) as CryptoKeyPair
  const rawPub = new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey))
  return {
    privateKey: pair.privateKey,
    peerAuthKeyB64: toStandardBase64(rawPub),
  }
}

async function completeAgentSideStreamHandshake(args: {
  clientHello: CipherHandshakePayload
  streamId: string
  sessionId: string
  mode: string
  deviceIdentity?: { privateKey: CryptoKey; peerAuthKeyB64: string }
  tamperSig?: boolean
}) {
  const agentPair = (await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, [
    'deriveBits',
  ])) as CryptoKeyPair
  const agentPubBytes = new Uint8Array(await crypto.subtle.exportKey('raw', agentPair.publicKey))
  const agentNonceBytes = new Uint8Array(16)
  crypto.getRandomValues(agentNonceBytes)

  const clientPubBytes = fromStandardBase64(args.clientHello.pub_key_b64)!
  const clientNonceBytes = fromStandardBase64(args.clientHello.nonce_b64)!
  const streamIdBytes = uuidStringToBytes(args.streamId)
  const sessionIdBytes = uuidStringToBytes(args.sessionId)
  const modeByte = sessionE2eeModeByte(args.mode)

  let peerAuthSigB64: string | undefined
  if (args.deviceIdentity) {
    const transcript = buildSessionHandshakeTranscript({
      streamIdBytes,
      sessionIdBytes,
      modeByte,
      clientPubBytes,
      agentPubBytes,
      clientNonceBytes,
      agentNonceBytes,
    })
    const sigRaw = new Uint8Array(
      await crypto.subtle.sign(
        { name: 'ECDSA', hash: 'SHA-256' },
        args.deviceIdentity.privateKey,
        transcript,
      ),
    )
    if (args.tamperSig) sigRaw[0] = (sigRaw[0]! ^ 0xff) & 0xff
    peerAuthSigB64 = toBase64Url(sigRaw)
  }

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
  const suffix = concatBytes(streamIdBytes, sessionIdBytes, new Uint8Array([modeByte]))
  const keyC2s = await crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt, info: concatBytes(SESSION_E2EE_INFO_C2S_PREFIX, suffix) },
    hkdfKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['decrypt'],
  )
  const keyS2c = await crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt, info: concatBytes(SESSION_E2EE_INFO_S2C_PREFIX, suffix) },
    hkdfKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt'],
  )

  const agentHandshake: CipherHandshakePayload = {
    role: 'agent',
    pub_key_b64: toStandardBase64(agentPubBytes),
    nonce_b64: toStandardBase64(agentNonceBytes),
    ...(peerAuthSigB64 ? { peer_auth_sig_b64: peerAuthSigB64 } : {}),
  }

  return {
    agentHandshake,
    async encryptFromAgent(seq: bigint, innerFrameWire: Uint8Array, dirOverride?: CipherDirection) {
      const dir = dirOverride ?? CipherDirection.AgentToClient
      const seqBytes = u64Be(seq)
      const nonce = concatBytes(SESSION_E2EE_NONCE_S2C_PREFIX, seqBytes)
      const aad = concatBytes(streamIdBytes, sessionIdBytes, new Uint8Array([modeByte, dir]), seqBytes)
      const ct = new Uint8Array(
        await crypto.subtle.encrypt(
          { name: 'AES-GCM', iv: nonce, additionalData: aad, tagLength: 128 },
          keyS2c,
          new Uint8Array(innerFrameWire),
        ),
      )
      return encodeCipherPayloadBody(dir, seq, ct)
    },
    async decryptFromClient(cipherBody: Uint8Array) {
      const decoded = decodeCipherPayloadBody(cipherBody)
      expect(decoded.direction).toBe(CipherDirection.ClientToAgent)
      const seqBytes = u64Be(decoded.seq)
      const nonce = concatBytes(SESSION_E2EE_NONCE_C2S_PREFIX, seqBytes)
      const aad = concatBytes(
        streamIdBytes,
        sessionIdBytes,
        new Uint8Array([modeByte, CipherDirection.ClientToAgent]),
        seqBytes,
      )
      const pt = new Uint8Array(
        await crypto.subtle.decrypt(
          { name: 'AES-GCM', iv: nonce, additionalData: aad, tagLength: 128 },
          keyC2s,
          decoded.ciphertext,
        ),
      )
      return { seq: decoded.seq, inner: decodeMhssFrame(pt)! }
    },
  }
}

async function encryptOneShotFromAgent(args: {
  clientPubB64: string
  clientNonceB64: string
  context: string
  plaintextObj: Record<string, unknown>
  deviceIdentity?: { privateKey: CryptoKey; peerAuthKeyB64: string }
}) {
  const agentPair = (await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, [
    'deriveBits',
  ])) as CryptoKeyPair
  const agentPubBytes = new Uint8Array(await crypto.subtle.exportKey('raw', agentPair.publicKey))
  const agentNonceBytes = new Uint8Array(16)
  crypto.getRandomValues(agentNonceBytes)
  const clientPubBytes = fromStandardBase64(args.clientPubB64)!
  const clientNonceBytes = fromStandardBase64(args.clientNonceB64)!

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
  const nonce = concatBytes(RECORDING_E2EE_NONCE_PREFIX, u64Be(1n))
  const plaintextBytes = new TextEncoder().encode(JSON.stringify(args.plaintextObj))
  const ct = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: nonce, additionalData: info, tagLength: 128 },
      key,
      plaintextBytes,
    ),
  )

  let peerAuthSigB64: string | undefined
  if (args.deviceIdentity) {
    const transcript = buildRecordingHandshakeTranscript({
      context: args.context,
      clientPubBytes,
      agentPubBytes,
      clientNonceBytes,
      agentNonceBytes,
    })
    const sigRaw = new Uint8Array(
      await crypto.subtle.sign(
        { name: 'ECDSA', hash: 'SHA-256' },
        args.deviceIdentity.privateKey,
        transcript,
      ),
    )
    peerAuthSigB64 = toBase64Url(sigRaw)
  }

  return {
    agent_pub_b64: toStandardBase64(agentPubBytes),
    agent_nonce_b64: toStandardBase64(agentNonceBytes),
    ...(peerAuthSigB64 ? { peer_auth_sig_b64: peerAuthSigB64 } : {}),
    ciphertext_b64: toStandardBase64(ct),
  }
}

describe('Web TerminalHub E2EE Stream Manager, Takeover Rebinding, DTOs, SSE & Redacted Preview', () => {
  let mgr: WebTerminalStreamManager
  const origWebSocket = globalThis.WebSocket
  const origFetch = globalThis.fetch

  beforeEach(() => {
    setActivePinia(createPinia())
    FakeWebSocket.instances = []
    mgr = new WebTerminalStreamManager()
  })

  afterEach(() => {
    mgr.disposeGlobalListeners()
    mgr.disposeForAccountEpoch(99)
    globalThis.WebSocket = origWebSocket
    globalThis.fetch = origFetch
    vi.restoreAllMocks()
  })

  it('builds exact bounded WSS stream endpoint URL and roundtrips MHSS binary wire frames', () => {
    const url = buildSessionStreamWsUrl('6760000000000000000000aa', SAMPLE_SESSION.session_id, 'attach')
    expect(url).toContain('/api/tenant/6760000000000000000000aa/ssh-directory/sessions/')
    expect(url).toContain('/stream?mode=attach&initial_credits=262144')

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

  it('Board C #4: Phase 4 ISO-8601 DTO adaptation handles started_at/finished_at/created_at/command_display/active_attempt_id/dispatching cleanly', () => {
    const adaptedRow = adaptDirectorySessionRow({
      session_id: '22222222-3333-4444-8555-666666666666',
      agent_id: '676000000000000000000009',
      process_state: 'running',
      connectivity_state: 'online',
      attachment_state: 'detached',
      recording_state: 'unavailable',
    })
    expect(adaptedRow.tail_lines).toEqual([])
    const barePane = mgr.openOrFocusSession('t1', adaptedRow)
    expect(barePane.sessionId).toBe(adaptedRow.session_id)

    const createPayload = toServerCreateExecJobPayload({
      target_agent_ids: ['a1', 'a2'],
      command: 'nvidia-smi -L',
      execution_mode: 'Argv',
      public_params: { env: 'prod' },
      secret_params: { token: 'real-secret-value' },
      timeout_secs: 60,
    })
    expect(createPayload.execution_mode).toBe('argv')
    expect(createPayload.program).toBe('nvidia-smi')

    const job = adaptExecJobDetail({
      job: {
        job_id: 'job-iso-web-1',
        execution_mode: 'shell_typed',
        command_display: 'systemctl status meshharbord',
        created_at: '2026-12-29T12:00:00.000Z',
        finished_at: '2026-12-29T12:00:03.500Z',
      },
      runs: [
        {
          run_id: 'r1',
          agent_id: 'a1',
          agent_name: 'gpu-1',
          active_attempt_id: 'att-2',
          status: 'succeeded',
        },
        {
          run_id: 'r2',
          agent_id: 'a2',
          agent_name: 'gpu-2',
          active_attempt_id: 'att-3',
          status: 'dispatching',
        },
      ],
      attempts: [
        {
          attempt_id: 'att-2',
          run_id: 'r1',
          agent_id: 'a1',
          attempt_no: 2,
          requires_secrets: true,
          exit_code: 0,
          started_at: '2026-12-29T12:00:00.500Z',
          finished_at: '2026-12-29T12:00:03.500Z',
        },
        {
          attempt_id: 'att-3',
          run_id: 'r2',
          agent_id: 'a2',
          attempt_no: 1,
          started_at: '2026-12-29T12:00:01.000Z',
          finished_at: null,
        },
      ],
    })
    expect(job.command_preview).toBe('systemctl status meshharbord')
    expect(job.title).toBe('systemctl status meshharbord')
    expect(job.created_at_ms).toBe(Date.parse('2026-12-29T12:00:00.000Z'))
    expect(job.finished_at_ms).toBe(Date.parse('2026-12-29T12:00:03.500Z'))
    expect(job.has_secret_params).toBe(true)
    expect(job.runs[0]!.attempt_id).toBe('att-2')
    expect(job.runs[0]!.duration_ms).toBe(3000)
    expect(job.runs[1]!.status).toBe('running')
    expect(Number.isNaN(job.runs[1]!.duration_ms)).toBe(false)

    expect(adaptExecJobList([job])).toHaveLength(1)
    expect(
      adaptSnippetList([
        {
          snippet_id: 'sn-1',
          name: 'Check Disk',
          execution_mode: 'raw_shell_template',
          script: 'df -h',
          params_schema: [],
        },
      ])[0]!.execution_mode,
    ).toBe('RawShellTemplate')
  })

  it('Board C #7 + P2 #2 + E2EE: performs WebCrypto ECDH+HKDF+AES-256-GCM handshake, verifies peer_auth_sig_b64, encrypts all Input/Resize/SnapshotAck, enforces UUID-only Resize, and rebinds on writer-to-writer takeover', async () => {
    globalThis.WebSocket = FakeWebSocket as unknown as typeof WebSocket
    const deviceIdentity = await createMockAgentDeviceIdentity()

    const pane = mgr.openOrFocusSession('tenant-live', SAMPLE_SESSION, {
      role: 'writer',
      connectLiveWs: true,
      peerAuthKey: deviceIdentity.peerAuthKeyB64,
    })
    expect(pane.connectionState).toBe('connecting')
    expect(pane.wireReady).toBe(false)
    expect(pane.e2eeReady).toBe(false)
    expect(pane.grantedLease).toBeNull()
    expect(pane.bindingId).toBe('') // NEVER fabricated `web-...`!
    expect(FakeWebSocket.instances).toHaveLength(1)
    const ws1 = FakeWebSocket.instances[0]!

    const internalMap = (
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
    ).internal
    const internalEntry = internalMap.get(SAMPLE_SESSION.session_id)!
    const writePayloads: Array<Uint8Array | string> = []
    internalEntry.term.write = vi.fn((data: Uint8Array | string, cb?: () => void) => {
      writePayloads.push(data)
      cb?.()
    })

    // Input queued BEFORE Ready/E2EE handshake -> ZERO plaintext Input frames sent!
    ;(mgr as unknown as { sendBinaryInput: (e: unknown, b: Uint8Array) => void }).sendBinaryInput(
      internalEntry,
      new TextEncoder().encode('ls -la\n'),
    )
    expect(ws1.sent).toHaveLength(0)

    // 1. Server sends outer Ready -> browser immediately sends CipherHandshake(role=client)!
    const serverStreamUuid = 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee'
    ws1.emitBinary(encodeMhssFrame(StreamFrameKind.Ready, 1, serverStreamUuid, 1, new Uint8Array(0)))

    await vi.waitFor(() => {
      expect(ws1.sent.length).toBeGreaterThanOrEqual(1)
    })
    const clientHsFrame = decodeMhssFrame(ws1.sent[0]!)!
    expect(clientHsFrame.kind).toBe(StreamFrameKind.CipherHandshake)
    const clientHello = JSON.parse(
      new TextDecoder().decode(clientHsFrame.payload),
    ) as CipherHandshakePayload
    expect(clientHello.role).toBe('client')
    expect(fromStandardBase64(clientHello.pub_key_b64)!.byteLength).toBe(65)
    expect(fromStandardBase64(clientHello.nonce_b64)!.byteLength).toBe(16)

    // STILL no plaintext Input frame sent before agent CipherHandshake completes!
    expect(ws1.sent.map(decodeMhssFrame).some((f) => f?.kind === StreamFrameKind.Input)).toBe(false)

    // 2. Agent responds with signed CipherHandshake(role=agent)
    const agentSide = await completeAgentSideStreamHandshake({
      clientHello,
      streamId: serverStreamUuid,
      sessionId: SAMPLE_SESSION.session_id,
      mode: 'attach',
      deviceIdentity,
    })
    ws1.emitBinary(
      encodeMhssFrame(
        StreamFrameKind.CipherHandshake,
        1,
        serverStreamUuid,
        0,
        new TextEncoder().encode(JSON.stringify(agentSide.agentHandshake)),
      ),
    )

    await vi.waitFor(() => {
      expect(pane.e2eeReady).toBe(true)
      expect(pane.connectionState).toBe('ready')
      expect(pane.peerAuthVerified).toBe(true)
      expect(ws1.sent.length).toBeGreaterThanOrEqual(2)
    })

    // Queued Input was flushed strictly inside CipherPayload (NEVER plaintext Input)!
    expect(ws1.sent.map(decodeMhssFrame).some((f) => f?.kind === StreamFrameKind.Input)).toBe(false)
    const encryptedInputOuter = decodeMhssFrame(ws1.sent[1]!)!
    expect(encryptedInputOuter.kind).toBe(StreamFrameKind.CipherPayload)
    const decInput = await agentSide.decryptFromClient(encryptedInputOuter.payload)
    expect(decInput.seq).toBe(1n)
    expect(decInput.inner.kind).toBe(StreamFrameKind.Input)
    expect(new TextDecoder().decode(decInput.inner.payload)).toBe('ls -la\n')

    // 3. Before LeaseGrant arrives, fitIfWriter MUST NOT send any fabricated `web-...` Resize!
    internalEntry.state.visible = true
    internalEntry.fitAddon.proposeDimensions = () => ({ cols: 140, rows: 40 })
    const fakeEl = { clientWidth: 1000, clientHeight: 600 } as HTMLElement
    const sentBeforeResize = ws1.sent.length
    expect(mgr.fitIfWriter(SAMPLE_SESSION.session_id, fakeEl)).toBe(true)
    await new Promise((r) => setTimeout(r, 20))
    expect(ws1.sent.length).toBe(sentBeforeResize) // deferred — zero fabricated `web-...` Resize!

    // 4. Agent sends encrypted LeaseGrant with real UUID binding_id -> browser installs grantedLease
    //    atomically and flushes deferred Resize encrypted inside CipherPayload!
    const grantedBindingUuid = '12345678-90ab-4cde-8f01-23456789abcd'
    const leaseGrantInner = encodeMhssFrame(
      StreamFrameKind.Control,
      1,
      serverStreamUuid,
      1,
      new TextEncoder().encode(
        JSON.stringify({
          op: 'lease_grant',
          writer_gen: 3,
          binding_gen: 6,
          binding_id: grantedBindingUuid,
          confirmed_input_offset: 7,
        }),
      ),
    )
    const leaseCipherBody = await agentSide.encryptFromAgent(1n, leaseGrantInner)
    ws1.emitBinary(encodeMhssFrame(StreamFrameKind.CipherPayload, 1, serverStreamUuid, 0, leaseCipherBody))

    await vi.waitFor(() => {
      expect(pane.grantedLease).toEqual({
        writerGen: 3,
        bindingGen: 6,
        bindingId: grantedBindingUuid,
        confirmedInputOffset: 7,
      })
      expect(ws1.sent.length).toBeGreaterThan(sentBeforeResize)
    })

    const encryptedResizeOuter = decodeMhssFrame(ws1.sent[ws1.sent.length - 1]!)!
    expect(encryptedResizeOuter.kind).toBe(StreamFrameKind.CipherPayload)
    const decResize = await agentSide.decryptFromClient(encryptedResizeOuter.payload)
    expect(decResize.seq).toBe(2n)
    expect(decResize.inner.kind).toBe(StreamFrameKind.Control)
    const resizeJson = JSON.parse(new TextDecoder().decode(decResize.inner.payload)) as {
      op: string
      writer_gen: number
      binding_gen: number
      binding_id: string
      cols: number
      rows: number
      resize_seq: number
    }
    expect(resizeJson).toEqual({
      op: 'resize',
      writer_gen: 3,
      binding_gen: 6,
      binding_id: grantedBindingUuid,
      cols: 140,
      rows: 40,
      resize_seq: 1,
    })
    expect(resizeJson.binding_id).not.toMatch(/^web-/)

    // 5. Agent sends encrypted Output(seq=2) -> decrypted and rendered to xterm!
    const outputPayload = concatBytes(u64Be(0n), new TextEncoder().encode('hello-e2ee-pty'))
    const outputInner = encodeMhssFrame(StreamFrameKind.Output, 1, serverStreamUuid, 1, outputPayload)
    const outputCipherBody = await agentSide.encryptFromAgent(2n, outputInner)
    ws1.emitBinary(encodeMhssFrame(StreamFrameKind.CipherPayload, 1, serverStreamUuid, 0, outputCipherBody))

    await vi.waitFor(() => {
      expect(
        writePayloads.some(
          (p) => p instanceof Uint8Array && new TextDecoder().decode(p) === 'hello-e2ee-pty',
        ),
      ).toBe(true)
    })

    // 6. Board C #7: Writer-to-writer takeover MUST rebind/reconnect active socket when
    //    returned (writer_gen, binding_gen, binding_id) differs from grantedLease — even though
    //    displayed role badge is ALREADY 'writer'!
    const newBindingUuid = 'fedcba98-7654-4321-89ab-cdef01234567'
    expect(pane.role).toBe('writer')
    mgr.applyServerControlTransition('tenant-live', SAMPLE_SESSION, {
      ok: true,
      status: 'active',
      role: 'writer',
      writer_gen: 5,
      binding_gen: 10,
      binding_id: newBindingUuid,
    })
    expect(ws1.closed).toBe(true)
    expect(FakeWebSocket.instances).toHaveLength(2)
    expect(pane.role).toBe('writer')
    expect(pane.grantedLease).toBeNull() // cleared until rebound socket receives LeaseGrant!

    // Global `mh:account-cleared` disposes singleton panes cleanly
    window.dispatchEvent(new CustomEvent('mh:account-cleared', { detail: { epoch: 5 } }))
    expect(mgr.reactiveState.openTabIds).toHaveLength(0)
    expect(FakeWebSocket.instances[1]!.closed).toBe(true)
  })

  it('E2EE fail-closed: rejects tampered ciphertext, replayed seq, and invalid agent peer_auth signature', async () => {
    globalThis.WebSocket = FakeWebSocket as unknown as typeof WebSocket
    const deviceIdentity = await createMockAgentDeviceIdentity()

    // Case A: Bad agent peer_auth signature fails closed during CipherHandshake!
    const paneBadSig = mgr.openOrFocusSession('tenant-sec', SAMPLE_SESSION, {
      role: 'writer',
      connectLiveWs: true,
      peerAuthKey: deviceIdentity.peerAuthKeyB64,
    })
    const wsBadSig = FakeWebSocket.instances[0]!
    const sidA = '11111111-2222-4333-8444-555555555551'
    wsBadSig.emitBinary(encodeMhssFrame(StreamFrameKind.Ready, 1, sidA, 1, new Uint8Array(0)))
    await vi.waitFor(() => expect(wsBadSig.sent.length).toBe(1))
    const helloA = JSON.parse(
      new TextDecoder().decode(decodeMhssFrame(wsBadSig.sent[0]!)!.payload),
    ) as CipherHandshakePayload
    const agentBadSig = await completeAgentSideStreamHandshake({
      clientHello: helloA,
      streamId: sidA,
      sessionId: SAMPLE_SESSION.session_id,
      mode: 'attach',
      deviceIdentity,
      tamperSig: true,
    })
    wsBadSig.emitBinary(
      encodeMhssFrame(
        StreamFrameKind.CipherHandshake,
        1,
        sidA,
        0,
        new TextEncoder().encode(JSON.stringify(agentBadSig.agentHandshake)),
      ),
    )
    await vi.waitFor(() => {
      expect(paneBadSig.connectionState).toBe('failed')
      expect(paneBadSig.e2eeReady).toBe(false)
      expect(wsBadSig.closed).toBe(true)
    })

    // Case B: Replay & tamper rejection on an established E2EE stream
    mgr.closeTab(SAMPLE_SESSION.session_id)
    const paneB = mgr.openOrFocusSession('tenant-sec', SAMPLE_SESSION, {
      role: 'writer',
      connectLiveWs: true,
      peerAuthKey: deviceIdentity.peerAuthKeyB64,
    })
    const wsB = FakeWebSocket.instances[1]!
    const sidB = '11111111-2222-4333-8444-555555555552'
    wsB.emitBinary(encodeMhssFrame(StreamFrameKind.Ready, 1, sidB, 1, new Uint8Array(0)))
    await vi.waitFor(() => expect(wsB.sent.length).toBe(1))
    const helloB = JSON.parse(
      new TextDecoder().decode(decodeMhssFrame(wsB.sent[0]!)!.payload),
    ) as CipherHandshakePayload
    const agentB = await completeAgentSideStreamHandshake({
      clientHello: helloB,
      streamId: sidB,
      sessionId: SAMPLE_SESSION.session_id,
      mode: 'attach',
      deviceIdentity,
    })
    wsB.emitBinary(
      encodeMhssFrame(
        StreamFrameKind.CipherHandshake,
        1,
        sidB,
        0,
        new TextEncoder().encode(JSON.stringify(agentB.agentHandshake)),
      ),
    )
    await vi.waitFor(() => expect(paneB.e2eeReady).toBe(true))

    // Valid seq=1 succeeds
    const validInner = encodeMhssFrame(
      StreamFrameKind.Output,
      1,
      sidB,
      1,
      concatBytes(u64Be(0n), new TextEncoder().encode('ok-1')),
    )
    const validBody1 = await agentB.encryptFromAgent(1n, validInner)
    wsB.emitBinary(encodeMhssFrame(StreamFrameKind.CipherPayload, 1, sidB, 0, validBody1))
    await new Promise((r) => setTimeout(r, 20))
    expect(paneB.connectionState).toBe('ready')

    // Replaying seq=1 MUST fail closed!
    wsB.emitBinary(encodeMhssFrame(StreamFrameKind.CipherPayload, 1, sidB, 0, validBody1))
    await vi.waitFor(() => {
      expect(paneB.connectionState).toBe('failed')
      expect(paneB.lastError).toMatch(/Replayed|out-of-order/i)
      expect(wsB.closed).toBe(true)
    })

    // Case C: Tampered AEAD ciphertext tag MUST fail closed!
    mgr.closeTab(SAMPLE_SESSION.session_id)
    const paneC = mgr.openOrFocusSession('tenant-sec', SAMPLE_SESSION, {
      role: 'writer',
      connectLiveWs: true,
    })
    const wsC = FakeWebSocket.instances[2]!
    const sidC = '11111111-2222-4333-8444-555555555553'
    wsC.emitBinary(encodeMhssFrame(StreamFrameKind.Ready, 1, sidC, 1, new Uint8Array(0)))
    await vi.waitFor(() => expect(wsC.sent.length).toBe(1))
    const helloC = JSON.parse(
      new TextDecoder().decode(decodeMhssFrame(wsC.sent[0]!)!.payload),
    ) as CipherHandshakePayload
    const agentC = await completeAgentSideStreamHandshake({
      clientHello: helloC,
      streamId: sidC,
      sessionId: SAMPLE_SESSION.session_id,
      mode: 'attach',
    })
    wsC.emitBinary(
      encodeMhssFrame(
        StreamFrameKind.CipherHandshake,
        1,
        sidC,
        0,
        new TextEncoder().encode(JSON.stringify(agentC.agentHandshake)),
      ),
    )
    await vi.waitFor(() => expect(paneC.e2eeReady).toBe(true))

    const tamperedBody = await agentC.encryptFromAgent(1n, validInner)
    tamperedBody[tamperedBody.byteLength - 1] = (tamperedBody[tamperedBody.byteLength - 1]! ^ 0x55) & 0xff
    wsC.emitBinary(encodeMhssFrame(StreamFrameKind.CipherPayload, 1, sidC, 0, tamperedBody))
    await vi.waitFor(() => {
      expect(paneC.connectionState).toBe('failed')
      expect(wsC.closed).toBe(true)
    })
  })

  it('One-Shot E2EE: getDirectoryRecordingEvents, exportDirectoryRecording, and searchDirectorySessions decrypt opaque WebCrypto payloads locally', async () => {
    const deviceIdentity = await createMockAgentDeviceIdentity()
    const mockFetch = vi.fn(async (url: string, init?: RequestInit) => {
      const parsedUrl = new URL(url, 'https://meshharbor.local')
      if (parsedUrl.pathname.endsWith('/recording/events')) {
        const clientPubB64 = parsedUrl.searchParams.get('client_pub_b64')!
        const clientNonceB64 = parsedUrl.searchParams.get('client_nonce_b64')!
        expect(clientPubB64).toBeTruthy()
        expect(clientNonceB64).toBeTruthy()
        const reqId = 'req-ev-1'
        const enc = await encryptOneShotFromAgent({
          clientPubB64,
          clientNonceB64,
          context: `${reqId}:${SAMPLE_SESSION.session_id}:events`,
          plaintextObj: {
            events: [{ offset_ms: 250, raw_offset: 0, kind: 'output', data: 'decrypted-replay-line\n' }],
            cols: 132,
            rows: 40,
            duration_ms: 2500,
            replaced_non_utf8_bytes: 0,
            compaction_gaps: 0,
            truncated: false,
          },
          deviceIdentity,
        })
        return {
          ok: true,
          status: 200,
          headers: { get: () => 'application/json' },
          json: async () => ({
            request_id: reqId,
            session: SAMPLE_SESSION,
            ...enc,
          }),
        } as unknown as Response
      }

      if (parsedUrl.pathname.endsWith('/recording/export')) {
        const fmt = parsedUrl.searchParams.get('format')!
        const clientPubB64 = parsedUrl.searchParams.get('client_pub_b64')!
        const clientNonceB64 = parsedUrl.searchParams.get('client_nonce_b64')!
        const reqId = 'req-exp-1'
        const enc = await encryptOneShotFromAgent({
          clientPubB64,
          clientNonceB64,
          context: `${reqId}:${SAMPLE_SESSION.session_id}:${fmt}`,
          plaintextObj: {
            content_text: '{"version":2,"width":120,"height":32}\n[0.1,"o","secret-cast"]\n',
            replaced_non_utf8_bytes: 1,
            compaction_gaps: 0,
          },
          deviceIdentity,
        })
        return {
          ok: true,
          status: 200,
          headers: { get: () => 'application/json' },
          json: async () => ({
            request_id: reqId,
            format: fmt,
            filename: `meshharbor-7d1f2a10.${fmt}`,
            ...enc,
          }),
        } as unknown as Response
      }

      if (parsedUrl.pathname.endsWith('/search')) {
        const body = JSON.parse(String(init?.body ?? '{}')) as {
          query: string
          client_pub_b64: string
          client_nonce_b64: string
        }
        expect(body.client_pub_b64).toBeTruthy()
        expect(body.client_nonce_b64).toBeTruthy()
        const reqId = 'req-search-1'
        const enc = await encryptOneShotFromAgent({
          clientPubB64: body.client_pub_b64,
          clientNonceB64: body.client_nonce_b64,
          context: `${reqId}:search`,
          plaintextObj: {
            hits: [
              {
                session_id: SAMPLE_SESSION.session_id,
                snippet: 'matched-encrypted-output: nvidia-smi',
                ts_ms: 1735460000000,
                raw_offset: 128,
              },
            ],
          },
          deviceIdentity,
        })
        return {
          ok: true,
          status: 200,
          headers: { get: () => 'application/json' },
          json: async () => ({
            query: body.query,
            tier_one_hits: [],
            encrypted_agent_hits: [
              {
                request_id: reqId,
                agent_id: SAMPLE_SESSION.agent_id,
                device_name: SAMPLE_SESSION.device_name,
                ...enc,
              },
            ],
            coverage: { searched: [SAMPLE_SESSION.agent_id], offline: [], timed_out: [], truncated: [] },
            elapsed_ms: 19,
          }),
        } as unknown as Response
      }

      throw new Error(`Unexpected URL: ${url}`)
    })
    globalThis.fetch = mockFetch as unknown as typeof globalThis.fetch

    const evBundle = await getDirectoryRecordingEvents('t-e2ee', SAMPLE_SESSION.session_id, {
      peerAuthKey: deviceIdentity.peerAuthKeyB64,
    })
    expect(evBundle.cols).toBe(132)
    expect(evBundle.rows).toBe(40)
    expect(evBundle.events).toHaveLength(1)
    expect(evBundle.events[0]!.data).toBe('decrypted-replay-line\n')

    const exp = await exportDirectoryRecording('t-e2ee', SAMPLE_SESSION.session_id, 'cast', {
      peerAuthKey: deviceIdentity.peerAuthKeyB64,
    })
    expect(exp.content_text).toContain('secret-cast')
    expect(exp.non_utf8_replacements).toBe(1)

    const search = await searchDirectorySessions('t-e2ee', 'nvidia-smi', {
      peerAuthKeysByAgent: { [SAMPLE_SESSION.agent_id]: deviceIdentity.peerAuthKeyB64 },
    })
    expect(search.hits).toHaveLength(1)
    expect(search.hits[0]!.tier).toBe('recording')
    expect(search.hits[0]!.line_excerpt).toContain('matched-encrypted-output')
  })

  it('Board C #12: streamFleetExecJobOutput parses job_snapshot + stored output_chunk + job_finished and immediately transitions fast/pre-completed jobs out of queued', async () => {
    const ssePayload = [
      `data: ${JSON.stringify({
        event: 'job_snapshot',
        job: {
          job_id: 'job-fast-1',
          execution_mode: 'shell_typed',
          command_display: 'echo fast-done',
          created_at: '2026-12-29T15:00:00Z',
          finished_at: '2026-12-29T15:00:01Z',
        },
        counts: { total: 1, succeeded: 1 },
        runs: [
          {
            run_id: 'run-1',
            agent_id: 'agent-1',
            agent_name: 'siat63',
            active_attempt_id: 'att-fast-1',
            status: 'succeeded',
          },
        ],
        attempts: [
          {
            attempt_id: 'att-fast-1',
            run_id: 'run-1',
            agent_id: 'agent-1',
            attempt_no: 1,
            exit_code: 0,
            containment_status: 'confirmed_clean',
            output_drain_status: 'complete',
            started_at: '2026-12-29T15:00:00Z',
            finished_at: '2026-12-29T15:00:01Z',
          },
        ],
      })}\n\n`,
      `data: ${JSON.stringify({
        event: 'output_chunk',
        job_id: 'job-fast-1',
        run_id: 'run-1',
        attempt_id: 'att-fast-1',
        agent_id: 'agent-1',
        stream: 'stdout',
        stream_offset: 0,
        data_b64: btoa('fast-done\n'),
        text: 'fast-done\n',
      })}\n\n`,
      `data: ${JSON.stringify({
        event: 'job_finished',
        job_id: 'job-fast-1',
        counts: { total: 1, succeeded: 1 },
      })}\n\n`,
    ].join('')

    const encoder = new TextEncoder()
    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(encoder.encode(ssePayload))
        controller.close()
      },
    })
    globalThis.fetch = vi.fn(async () => ({
      ok: true,
      status: 200,
      body: stream,
    })) as unknown as typeof globalThis.fetch

    // Initial job state from POST /exec/jobs creation response starts in `queued`!
    let jobState = adaptExecJobDetail({
      job: {
        job_id: 'job-fast-1',
        execution_mode: 'shell_typed',
        command_display: 'echo fast-done',
        created_at: '2026-12-29T15:00:00Z',
      },
      runs: [
        {
          run_id: 'run-1',
          agent_id: 'agent-1',
          agent_name: 'siat63',
          active_attempt_id: 'att-fast-1',
          status: 'queued',
        },
      ],
      attempts: [{ attempt_id: 'att-fast-1', run_id: 'run-1', agent_id: 'agent-1', attempt_no: 1 }],
    })
    expect(jobState.runs[0]!.status).toBe('queued')

    const seenEvents: WebExecSseEvent[] = []
    await streamFleetExecJobOutput('t-fast', 'job-fast-1', (ev) => {
      seenEvents.push(ev)
      jobState = applyExecSseEventToJob(jobState, ev)
    })

    expect(seenEvents.map((e) => e.event)).toEqual(['job_snapshot', 'output_chunk', 'job_finished'])
    expect(seenEvents[0]!.snapshot?.runs[0]!.status).toBe('succeeded')
    expect(jobState.runs[0]!.status).toBe('succeeded')
    expect(jobState.runs[0]!.exit_code).toBe(0)
    expect(jobState.runs[0]!.duration_ms).toBe(1000)
    expect(jobState.runs[0]!.chunks).toHaveLength(1)
    expect(jobState.runs[0]!.chunks[0]!.text).toBe('fast-done\n')
  })

  it('Board C P2 #1 & #4: TerminalExecStudio clears/invalidates redacted preview on Clear/Edit/Post-Run, refuses literal [REDACTED] submission, and emits select-job for historical jobs', async () => {
    const vuetify = createVuetify({ components, directives })
    const secretSnippet = {
      id: 'snip-secret-1',
      name: 'Deploy Secret',
      description: 'Uses secret token',
      execution_mode: 'ShellTyped' as const,
      command_template: 'mh-deploy --env {{env}} --token {{api_token}}',
      tags: ['deploy'],
      timeout_secs: 60,
      params: [
        { name: 'env', label: 'Env', param_type: 'string' as const, required: true, default_value: 'prod' },
        { name: 'api_token', label: 'API Token', param_type: 'secret' as const, required: true },
      ],
    }
    const histJob1 = adaptExecJobDetail({
      job: {
        job_id: 'hist-web-1',
        execution_mode: 'shell_typed',
        command_display: 'echo first',
        created_at: '2026-12-29T10:00:00Z',
        finished_at: '2026-12-29T10:00:01Z',
      },
      runs: [{ run_id: 'r1', agent_id: 'a1', agent_name: 'siat63', active_attempt_id: 'att-1', status: 'succeeded' }],
      attempts: [{ attempt_id: 'att-1', run_id: 'r1', agent_id: 'a1', attempt_no: 1, exit_code: 0 }],
    })
    const histJob2 = adaptExecJobDetail({
      job: {
        job_id: 'hist-web-2',
        execution_mode: 'argv',
        command_display: 'uname -a',
        created_at: '2026-12-29T09:00:00Z',
        finished_at: '2026-12-29T09:00:01Z',
      },
      runs: [{ run_id: 'r2', agent_id: 'a1', agent_name: 'siat63', active_attempt_id: 'att-2', status: 'succeeded' }],
      attempts: [{ attempt_id: 'att-2', run_id: 'r2', agent_id: 'a1', attempt_no: 1, exit_code: 0 }],
    })

    const wrapper = mount(TerminalExecStudio, {
      props: {
        sessions: [SAMPLE_SESSION],
        jobs: [histJob1, histJob2],
        snippets: [secretSnippet],
      },
      global: {
        plugins: [vuetify],
        stubs: {
          VNavigationDrawer: { template: '<div data-stub="drawer"><slot /></div>' },
          VDialog: { template: '<div data-stub="dialog"><slot /></div>' },
        },
      },
    })

    // Board C #4: Initial selection & clicking older historical job emit `select-job`!
    expect(wrapper.emitted('select-job')?.[0]).toEqual(['hist-web-1'])
    await wrapper.find('[data-testid="web-exec-history-item-hist-web-2"]').trigger('click')
    expect(wrapper.emitted('select-job')?.some((args) => args[0] === 'hist-web-2')).toBe(true)

    const vm = wrapper.vm as unknown as {
      openParamDialog: (s: typeof secretSnippet) => void
      paramValues: Record<string, string>
      applyParams: () => void
      clearStagedDraft: () => void
      onCommandEdited: (next: string) => void
      submitRun: () => void
      commandText: string
    }

    // 1. Apply secret params -> preview shows `[REDACTED]`
    vm.openParamDialog(secretSnippet)
    vm.paramValues = { env: 'prod', api_token: 'super-fresh-secret' }
    vm.applyParams()
    await wrapper.vm.$nextTick()
    expect(vm.commandText).toBe('mh-deploy --env prod --token [REDACTED]')

    // 2. Click Clear -> preview cleared; attempting to run literal `[REDACTED]` is REJECTED!
    vm.clearStagedDraft()
    await wrapper.vm.$nextTick()
    expect(vm.commandText).toBe('')
    vm.commandText = 'mh-deploy --env prod --token [REDACTED]'
    vm.onCommandEdited(vm.commandText)
    vm.submitRun()
    await wrapper.vm.$nextTick()
    expect(wrapper.emitted('run-job')).toBeUndefined()
    expect(wrapper.find('[data-testid="web-exec-redacted-alert"]').exists()).toBe(true)

    // 3. Re-stage with fresh secret, then edit command (invalidating draft while leaving `[REDACTED]`) -> REJECTED!
    vm.openParamDialog(secretSnippet)
    vm.paramValues = { env: 'prod', api_token: 'fresh-secret-2' }
    vm.applyParams()
    await wrapper.vm.$nextTick()
    vm.commandText = 'mh-deploy --env staging --token [REDACTED]'
    vm.onCommandEdited(vm.commandText)
    vm.submitRun()
    await wrapper.vm.$nextTick()
    expect(wrapper.emitted('run-job')).toBeUndefined()

    // 4. Re-stage with fresh secret and Run -> dispatches template + secret_params once and wipes preview;
    //    subsequent Run click CANNOT submit literal `[REDACTED]`!
    vm.openParamDialog(secretSnippet)
    vm.paramValues = { env: 'prod', api_token: 'fresh-secret-3' }
    vm.applyParams()
    await wrapper.vm.$nextTick()
    vm.submitRun()
    await wrapper.vm.$nextTick()
    const runEmits = wrapper.emitted('run-job')!
    expect(runEmits).toHaveLength(1)
    expect(runEmits[0]![0]).toMatchObject({
      command: 'mh-deploy --env {{env}} --token {{api_token}}',
      secret_params: { api_token: 'fresh-secret-3' },
    })
    expect(vm.commandText).toBe('')
    vm.submitRun()
    expect(wrapper.emitted('run-job')).toHaveLength(1)
  })

  it('Board C #5: takeover replacement socket appends resume_binding_id/resume_writer_gen/resume_binding_gen, fences input until LeaseGrant, then sends encrypted input & UUID resize', async () => {
    globalThis.WebSocket = FakeWebSocket as unknown as typeof WebSocket
    const deviceIdentity = await createMockAgentDeviceIdentity()

    const pane = mgr.openOrFocusSession('tenant-takeover', SAMPLE_SESSION, {
      role: 'observer',
      connectLiveWs: true,
      peerAuthKey: deviceIdentity.peerAuthKeyB64,
    })
    expect(FakeWebSocket.instances).toHaveLength(1)
    const wsWatch = FakeWebSocket.instances[0]!
    expect(wsWatch.url).toContain('mode=watch')

    const internalMap = (
      mgr as unknown as {
        internal: Map<
          string,
          {
            term: { write: unknown }
            fitAddon: { proposeDimensions: () => { cols: number; rows: number } }
            state: typeof pane
          }
        >
      }
    ).internal
    const internalEntry = internalMap.get(SAMPLE_SESSION.session_id)!
    internalEntry.term.write = vi.fn((_data: Uint8Array | string, cb?: () => void) => cb?.())
    internalEntry.state.visible = true
    internalEntry.fitAddon.proposeDimensions = () => ({ cols: 148, rows: 42 })

    // HTTP Handoff/Steal takeover returns new authoritative lease!
    const grantedUuid = 'ab12cd34-5678-49ab-8cde-0123456789ef'
    mgr.applyServerControlTransition('tenant-takeover', SAMPLE_SESSION, {
      ok: true,
      status: 'active',
      role: 'writer',
      writer_gen: 7,
      binding_gen: 11,
      binding_id: grantedUuid,
    })

    expect(wsWatch.closed).toBe(true)
    expect(FakeWebSocket.instances).toHaveLength(2)
    const wsTakeover = FakeWebSocket.instances[1]!
    const parsedUrl = new URL(wsTakeover.url)
    expect(parsedUrl.searchParams.get('mode')).toBe('attach')
    expect(parsedUrl.searchParams.get('resume_binding_id')).toBe(grantedUuid)
    expect(parsedUrl.searchParams.get('resume_writer_gen')).toBe('7')
    expect(parsedUrl.searchParams.get('resume_binding_gen')).toBe('11')
    expect(pane.grantedLease).toBeNull()

    // Complete outer Ready -> CipherHandshake on replacement socket.
    const takeoverStreamId = '22222222-3333-4444-8555-666666666601'
    wsTakeover.emitBinary(
      encodeMhssFrame(StreamFrameKind.Ready, 1, takeoverStreamId, 1, new Uint8Array(0)),
    )
    await vi.waitFor(() => expect(wsTakeover.sent.length).toBe(1))
    const clientHello = JSON.parse(
      new TextDecoder().decode(decodeMhssFrame(wsTakeover.sent[0]!)!.payload),
    ) as CipherHandshakePayload
    const agentSide = await completeAgentSideStreamHandshake({
      clientHello,
      streamId: takeoverStreamId,
      sessionId: SAMPLE_SESSION.session_id,
      mode: 'attach',
      deviceIdentity,
    })
    wsTakeover.emitBinary(
      encodeMhssFrame(
        StreamFrameKind.CipherHandshake,
        1,
        takeoverStreamId,
        0,
        new TextEncoder().encode(JSON.stringify(agentSide.agentHandshake)),
      ),
    )
    await vi.waitFor(() => expect(pane.e2eeReady).toBe(true))

    // Keyboard input AND Resize MUST stay fenced until authoritative LeaseGrant arrives!
    ;(mgr as unknown as { sendBinaryInput: (e: unknown, b: Uint8Array) => void }).sendBinaryInput(
      internalEntry,
      new TextEncoder().encode('echo bound-writer\n'),
    )
    const fakeEl = { clientWidth: 1100, clientHeight: 640 } as HTMLElement
    expect(mgr.fitIfWriter(SAMPLE_SESSION.session_id, fakeEl)).toBe(true)
    await new Promise((r) => setTimeout(r, 25))
    expect(wsTakeover.sent).toHaveLength(1) // ONLY CipherHandshake; zero CipherPayload yet!

    // Agent confirms transport binding via encrypted SessionStreamControl::LeaseGrant!
    const leaseGrantInner = encodeMhssFrame(
      StreamFrameKind.Control,
      1,
      takeoverStreamId,
      1,
      new TextEncoder().encode(
        JSON.stringify({
          op: 'lease_grant',
          writer_gen: 7,
          binding_gen: 11,
          binding_id: grantedUuid,
          confirmed_input_offset: 64,
        }),
      ),
    )
    const leaseCipher = await agentSide.encryptFromAgent(1n, leaseGrantInner)
    wsTakeover.emitBinary(
      encodeMhssFrame(StreamFrameKind.CipherPayload, 1, takeoverStreamId, 0, leaseCipher),
    )

    await vi.waitFor(() => {
      expect(pane.grantedLease).toEqual({
        writerGen: 7,
        bindingGen: 11,
        bindingId: grantedUuid,
        confirmedInputOffset: 64,
      })
      expect(wsTakeover.sent.length).toBeGreaterThanOrEqual(3)
    })

    // Both encrypted Input and encrypted UUID Resize were flushed cleanly after LeaseGrant!
    const outerInput = decodeMhssFrame(wsTakeover.sent[1]!)!
    expect(outerInput.kind).toBe(StreamFrameKind.CipherPayload)
    const decInput = await agentSide.decryptFromClient(outerInput.payload)
    expect(decInput.inner.kind).toBe(StreamFrameKind.Input)
    expect(new TextDecoder().decode(decInput.inner.payload)).toBe('echo bound-writer\n')

    const outerResize = decodeMhssFrame(wsTakeover.sent[2]!)!
    expect(outerResize.kind).toBe(StreamFrameKind.CipherPayload)
    const decResize = await agentSide.decryptFromClient(outerResize.payload)
    expect(decResize.inner.kind).toBe(StreamFrameKind.Control)
    expect(JSON.parse(new TextDecoder().decode(decResize.inner.payload))).toEqual({
      op: 'resize',
      writer_gen: 7,
      binding_gen: 11,
      binding_id: grantedUuid,
      resize_seq: 1,
      cols: 148,
      rows: 42,
    })
  })

  it('Board C #6 + Board B #6: Watch stream sends SnapshotBarrierAck as outer non-plaintext frame (never CipherPayload) and receives subsequent live encrypted Output', async () => {
    globalThis.WebSocket = FakeWebSocket as unknown as typeof WebSocket
    const deviceIdentity = await createMockAgentDeviceIdentity()

    const pane = mgr.openOrFocusSession('tenant-watch', SAMPLE_SESSION, {
      role: 'observer',
      connectLiveWs: true,
      peerAuthKey: deviceIdentity.peerAuthKeyB64,
    })
    const wsWatch = FakeWebSocket.instances[0]!
    expect(wsWatch.url).toContain('mode=watch')

    const internalMap = (
      mgr as unknown as {
        internal: Map<string, { term: { write: unknown } }>
      }
    ).internal
    const writePayloads: Array<Uint8Array | string> = []
    internalMap.get(SAMPLE_SESSION.session_id)!.term.write = vi.fn(
      (data: Uint8Array | string, cb?: () => void) => {
        writePayloads.push(data)
        cb?.()
      },
    )

    const watchStreamId = '33333333-4444-4555-8666-777777777702'
    wsWatch.emitBinary(encodeMhssFrame(StreamFrameKind.Ready, 1, watchStreamId, 1, new Uint8Array(0)))
    await vi.waitFor(() => expect(wsWatch.sent.length).toBe(1))
    const clientHello = JSON.parse(
      new TextDecoder().decode(decodeMhssFrame(wsWatch.sent[0]!)!.payload),
    ) as CipherHandshakePayload

    const agentSide = await completeAgentSideStreamHandshake({
      clientHello,
      streamId: watchStreamId,
      sessionId: SAMPLE_SESSION.session_id,
      mode: 'watch',
      deviceIdentity,
    })
    wsWatch.emitBinary(
      encodeMhssFrame(
        StreamFrameKind.CipherHandshake,
        1,
        watchStreamId,
        0,
        new TextEncoder().encode(JSON.stringify(agentSide.agentHandshake)),
      ),
    )
    await vi.waitFor(() => expect(pane.e2eeReady).toBe(true))

    // Agent sends encrypted SnapshotBarrier over Watch stream!
    const barrierInner = encodeMhssFrame(
      StreamFrameKind.SnapshotBarrier,
      1,
      watchStreamId,
      2,
      new TextEncoder().encode(
        JSON.stringify({
          barrier_seq: 99,
          at_offset: 128,
          resize_seq: 1,
          cols: 120,
          rows: 32,
          degraded: false,
          state_b64: btoa('watch-snapshot-screen\r\n'),
          parser_carry_b64: '',
        }),
      ),
    )
    const barrierCipher = await agentSide.encryptFromAgent(1n, barrierInner)
    wsWatch.emitBinary(
      encodeMhssFrame(StreamFrameKind.CipherPayload, 1, watchStreamId, 0, barrierCipher),
    )

    await vi.waitFor(() => expect(wsWatch.sent.length).toBeGreaterThanOrEqual(2))

    // Verify browser sent outer SnapshotBarrierAck (kind=9, 8-byte u64 barrier_seq=99), NOT CipherPayload!
    const sentFrames = wsWatch.sent.map((raw) => decodeMhssFrame(raw)!)
    expect(sentFrames.some((f) => f.kind === StreamFrameKind.CipherPayload)).toBe(false)
    const ackFrame = sentFrames.find((f) => f.kind === StreamFrameKind.SnapshotBarrierAck)
    expect(ackFrame).toBeDefined()
    expect(ackFrame!.payload.byteLength).toBe(8)
    const ackView = new DataView(
      ackFrame!.payload.buffer,
      ackFrame!.payload.byteOffset,
      ackFrame!.payload.byteLength,
    )
    expect(ackView.getBigUint64(0, false)).toBe(99n)
    expect(Number(ackFrame!.outputGeneration)).toBe(2)

    // Subsequent live encrypted Output arrives cleanly after barrier clears!
    const liveInner = encodeMhssFrame(
      StreamFrameKind.Output,
      1,
      watchStreamId,
      2,
      concatBytes(u64Be(128n), new TextEncoder().encode('live-after-barrier\r\n')),
    )
    const liveCipher = await agentSide.encryptFromAgent(2n, liveInner)
    wsWatch.emitBinary(encodeMhssFrame(StreamFrameKind.CipherPayload, 1, watchStreamId, 0, liveCipher))

    await vi.waitFor(() => {
      expect(writePayloads.some((p) => typeof p === 'string' && p.includes('live-after-barrier'))).toBe(
        true,
      )
    })
    expect(pane.connectionState).toBe('ready')
    expect(wsWatch.sent.map((raw) => decodeMhssFrame(raw)!.kind)).not.toContain(
      StreamFrameKind.CipherPayload,
    )
  })

  it('Board C #2: strictly isolates exec output by attempt_id so Attempt A offset-0 output never contaminates Attempt B rerun', async () => {
    const attemptAJob = adaptExecJobDetail({
      job: {
        job_id: 'job-rerun-iso',
        execution_mode: 'shell_typed',
        command_display: 'verify.sh',
        created_at: '2026-12-29T16:00:00Z',
        finished_at: '2026-12-29T16:00:02Z',
      },
      runs: [
        {
          run_id: 'run-1',
          agent_id: 'agent-1',
          agent_name: 'siat63',
          active_attempt_id: 'att-a',
          status: 'failed',
        },
      ],
      attempts: [
        {
          attempt_id: 'att-a',
          run_id: 'run-1',
          agent_id: 'agent-1',
          attempt_no: 1,
          exit_code: 1,
        },
      ],
    })
    const attemptBSnapshot = adaptExecJobDetail({
      job: {
        job_id: 'job-rerun-iso',
        execution_mode: 'shell_typed',
        command_display: 'verify.sh',
        created_at: '2026-12-29T16:00:00Z',
        finished_at: '2026-12-29T16:00:09Z',
      },
      runs: [
        {
          run_id: 'run-1',
          agent_id: 'agent-1',
          agent_name: 'siat63',
          active_attempt_id: 'att-b',
          status: 'succeeded',
        },
      ],
      attempts: [
        { attempt_id: 'att-a', run_id: 'run-1', agent_id: 'agent-1', attempt_no: 1, exit_code: 1 },
        { attempt_id: 'att-b', run_id: 'run-1', agent_id: 'agent-1', attempt_no: 2, exit_code: 0 },
      ],
    })

    // Seed Attempt A with offset-0 "old-fail\n"
    let state = applyExecSseEventToJob(attemptAJob, {
      event: 'output_chunk',
      job_id: 'job-rerun-iso',
      attempt_id: 'att-a',
      agent_id: 'agent-1',
      stream: 'stdout',
      stream_offset: 0,
      data_b64: btoa('old-fail\n'),
      ts_ms: 1000,
    })
    expect(state.runs[0]!.chunks[0]!.text).toBe('old-fail\n')

    // Rerun snapshot moves active_attempt_id -> att-b; Attempt A chunks MUST NOT carry over!
    state = applyExecSseEventToJob(state, {
      event: 'job_snapshot',
      job_id: 'job-rerun-iso',
      snapshot: attemptBSnapshot,
    })
    expect(state.runs[0]!.attempt_id).toBe('att-b')
    expect(state.runs[0]!.chunks).toHaveLength(0)

    // Production SSE replays Attempt A offset-0 ("old-fail") & run_status(failed), then Attempt B offset-0 ("new-pass")!
    state = applyExecSseEventToJob(state, {
      event: 'output_chunk',
      job_id: 'job-rerun-iso',
      attempt_id: 'att-a',
      agent_id: 'agent-1',
      stream: 'stdout',
      stream_offset: 0,
      data_b64: btoa('old-fail\n'),
      ts_ms: 1000,
    })
    state = applyExecSseEventToJob(state, {
      event: 'run_status',
      job_id: 'job-rerun-iso',
      attempt_id: 'att-a',
      agent_id: 'agent-1',
      status: 'failed',
      exit_code: 1,
    })
    state = applyExecSseEventToJob(state, {
      event: 'output_chunk',
      job_id: 'job-rerun-iso',
      attempt_id: 'att-b',
      agent_id: 'agent-1',
      stream: 'stdout',
      stream_offset: 0,
      data_b64: btoa('new-pass\n'),
      ts_ms: 2000,
    })

    expect(state.runs[0]!.attempt_id).toBe('att-b')
    expect(state.runs[0]!.status).toBe('succeeded')
    expect(state.runs[0]!.exit_code).toBe(0)
    expect(state.runs[0]!.chunks).toHaveLength(1)
    expect(state.runs[0]!.chunks[0]!.text).toBe('new-pass\n')
  })

  it('Board C P2 #3 + #2: TerminalHub invalidates aborted mid-stream history hydration and re-hydrates full output on return without cross-attempt contamination', async () => {
    vi.stubGlobal(
      'ResizeObserver',
      class {
        observe() {}
        unobserve() {}
        disconnect() {}
      },
    )
    const makeJobDetail = (jobId: string, attId: string, cmd: string) => ({
      job: {
        job_id: jobId,
        execution_mode: 'shell_typed',
        command_display: cmd,
        created_at: '2026-12-29T16:10:00Z',
        finished_at: '2026-12-29T16:10:03Z',
      },
      runs: [
        {
          run_id: `run-${jobId}`,
          agent_id: 'agent-1',
          agent_name: 'siat63',
          active_attempt_id: attId,
          status: 'succeeded',
        },
      ],
      attempts: [
        {
          attempt_id: `${attId}-old`,
          run_id: `run-${jobId}`,
          agent_id: 'agent-1',
          attempt_no: 1,
          exit_code: 1,
        },
        {
          attempt_id: attId,
          run_id: `run-${jobId}`,
          agent_id: 'agent-1',
          attempt_no: 2,
          exit_code: 0,
        },
      ],
    })

    const job1Detail = makeJobDetail('job-partial-1', 'att-1b', 'echo job-1')
    const job2Detail = makeJobDetail('job-partial-2', 'att-2b', 'echo job-2')

    let job1StreamCalls = 0
    let job1FirstSignalAborted = false
    const encoder = new TextEncoder()

    globalThis.fetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === 'string' ? input : input.toString()
      if (url.includes('/ssh-directory/sessions')) {
        return {
          ok: true,
          status: 200,
          headers: { get: () => 'application/json' },
          json: async () => ({ sessions: [] }),
        } as unknown as Response
      }
      if (url.includes('/exec/snippets')) {
        return {
          ok: true,
          status: 200,
          headers: { get: () => 'application/json' },
          json: async () => ({ snippets: [] }),
        } as unknown as Response
      }
      if (url.endsWith('/exec/jobs?limit=50')) {
        return {
          ok: true,
          status: 200,
          headers: { get: () => 'application/json' },
          json: async () => ({ jobs: [job1Detail, job2Detail] }),
        } as unknown as Response
      }
      if (url.endsWith('/exec/jobs/job-partial-1')) {
        return {
          ok: true,
          status: 200,
          headers: { get: () => 'application/json' },
          json: async () => job1Detail,
        } as unknown as Response
      }
      if (url.endsWith('/exec/jobs/job-partial-2')) {
        return {
          ok: true,
          status: 200,
          headers: { get: () => 'application/json' },
          json: async () => job2Detail,
        } as unknown as Response
      }
      if (url.endsWith('/exec/jobs/job-partial-1/stream')) {
        job1StreamCalls += 1
        const callNum = job1StreamCalls
        if (callNum === 1) {
          init?.signal?.addEventListener('abort', () => {
            job1FirstSignalAborted = true
          })
          // First stream emits Attempt A stale chunk + Attempt B chunk 1, then stays open (mid-stream)!
          const stream = new ReadableStream<Uint8Array>({
            start(controller) {
              const partial = [
                `data: ${JSON.stringify({
                  event: 'output_chunk',
                  job_id: 'job-partial-1',
                  attempt_id: 'att-1b-old',
                  agent_id: 'agent-1',
                  stream: 'stdout',
                  stream_offset: 0,
                  data_b64: btoa('old-fail\n'),
                })}\n\n`,
                `data: ${JSON.stringify({
                  event: 'output_chunk',
                  job_id: 'job-partial-1',
                  attempt_id: 'att-1b',
                  agent_id: 'agent-1',
                  stream: 'stdout',
                  stream_offset: 0,
                  data_b64: btoa('new-pass-chunk-1\n'),
                })}\n\n`,
              ].join('')
              controller.enqueue(encoder.encode(partial))
            },
          })
          return { ok: true, status: 200, body: stream } as unknown as Response
        }
        // Second stream (after switching back!) emits full backlog: Attempt A old + chunk 1 + chunk 2 + job_finished!
        const full = [
          `data: ${JSON.stringify({
            event: 'output_chunk',
            job_id: 'job-partial-1',
            attempt_id: 'att-1b-old',
            agent_id: 'agent-1',
            stream: 'stdout',
            stream_offset: 0,
            data_b64: btoa('old-fail\n'),
          })}\n\n`,
          `data: ${JSON.stringify({
            event: 'output_chunk',
            job_id: 'job-partial-1',
            attempt_id: 'att-1b',
            agent_id: 'agent-1',
            stream: 'stdout',
            stream_offset: 0,
            data_b64: btoa('new-pass-chunk-1\n'),
          })}\n\n`,
          `data: ${JSON.stringify({
            event: 'output_chunk',
            job_id: 'job-partial-1',
            attempt_id: 'att-1b',
            agent_id: 'agent-1',
            stream: 'stdout',
            stream_offset: 17,
            data_b64: btoa('new-pass-chunk-2\n'),
          })}\n\n`,
          `data: ${JSON.stringify({
            event: 'job_finished',
            job_id: 'job-partial-1',
            counts: { total: 1, succeeded: 1 },
          })}\n\n`,
        ].join('')
        const stream = new ReadableStream<Uint8Array>({
          start(controller) {
            controller.enqueue(encoder.encode(full))
            controller.close()
          },
        })
        return { ok: true, status: 200, body: stream } as unknown as Response
      }
      if (url.endsWith('/exec/jobs/job-partial-2/stream')) {
        const body = [
          `data: ${JSON.stringify({
            event: 'output_chunk',
            job_id: 'job-partial-2',
            attempt_id: 'att-2b',
            agent_id: 'agent-1',
            stream: 'stdout',
            stream_offset: 0,
            data_b64: btoa('job-2-complete\n'),
          })}\n\n`,
          `data: ${JSON.stringify({
            event: 'job_finished',
            job_id: 'job-partial-2',
            counts: { total: 1, succeeded: 1 },
          })}\n\n`,
        ].join('')
        const stream = new ReadableStream<Uint8Array>({
          start(controller) {
            controller.enqueue(encoder.encode(body))
            controller.close()
          },
        })
        return { ok: true, status: 200, body: stream } as unknown as Response
      }
      throw new Error(`Unexpected fetch URL: ${url}`)
    }) as unknown as typeof globalThis.fetch

    const vuetify = createVuetify({ components, directives })
    const pinia = createPinia()
    setActivePinia(pinia)
    const router = createRouter({
      history: createMemoryHistory(),
      routes: [{ path: '/tenant/:tenantId/terminal', name: 'terminal', component: TerminalHub }],
    })
    await router.push('/tenant/t-hist/terminal?tab=exec')
    await router.isReady()

    const wrapper = mount(TerminalHub, {
      global: {
        plugins: [pinia, vuetify, router],
        stubs: {
          VNavigationDrawer: { template: '<div data-stub="drawer"><slot /></div>' },
          VDialog: { template: '<div data-stub="dialog"><slot /></div>' },
        },
      },
    })

    // 1. Job 1 receives partial chunk 1 (and ignores Attempt A's "old-fail").
    await vi.waitFor(() => {
      expect(wrapper.text()).toContain('new-pass-chunk-1')
    })
    expect(wrapper.text()).not.toContain('old-fail')
    expect(job1StreamCalls).toBe(1)

    // 2. User switches away to Job 2 mid-stream -> aborts Job 1's SSE stream!
    await wrapper.find('[data-testid="web-exec-history-item-job-partial-2"]').trigger('click')
    await vi.waitFor(() => {
      expect(job1FirstSignalAborted).toBe(true)
      expect(wrapper.text()).toContain('job-2-complete')
    })

    // 3. User switches back to Job 1 -> MUST re-hydrate completely and recover chunk 1 + chunk 2!
    await wrapper.find('[data-testid="web-exec-history-item-job-partial-1"]').trigger('click')
    await vi.waitFor(() => {
      expect(job1StreamCalls).toBe(2)
      expect(wrapper.text()).toContain('new-pass-chunk-1')
      expect(wrapper.text()).toContain('new-pass-chunk-2')
    })
    expect(wrapper.text()).not.toContain('old-fail')

    // 4. Now that Job 1 finished cleanly (`job_finished`), switching away and back skips redundant replay!
    await wrapper.find('[data-testid="web-exec-history-item-job-partial-2"]').trigger('click')
    await flushPromises()
    await wrapper.find('[data-testid="web-exec-history-item-job-partial-1"]').trigger('click')
    await flushPromises()
    expect(job1StreamCalls).toBe(2)

    wrapper.unmount()
  })

  it('Board B #5: searchDirectorySessions decrypts multiple agents using distinct per-agent request_id and explicit e2ee_context', async () => {
    const idA = await createMockAgentDeviceIdentity()
    const idB = await createMockAgentDeviceIdentity()
    globalThis.fetch = vi.fn(async (_url: string, init?: RequestInit) => {
      const body = JSON.parse(String(init?.body ?? '{}')) as {
        query: string
        client_pub_b64: string
        client_nonce_b64: string
      }
      const encA = await encryptOneShotFromAgent({
        clientPubB64: body.client_pub_b64,
        clientNonceB64: body.client_nonce_b64,
        context: 'agent-req-alpha:search',
        plaintextObj: {
          hits: [{ session_id: 'sess-alpha', snippet: 'alpha-decrypted-hit', ts_ms: 1735460000100 }],
        },
        deviceIdentity: idA,
      })
      const encB = await encryptOneShotFromAgent({
        clientPubB64: body.client_pub_b64,
        clientNonceB64: body.client_nonce_b64,
        context: 'agent-req-beta:search',
        plaintextObj: {
          hits: [{ session_id: 'sess-beta', snippet: 'beta-context-hit', ts_ms: 1735460000200 }],
        },
        deviceIdentity: idB,
      })
      return {
        ok: true,
        status: 200,
        headers: { get: () => 'application/json' },
        json: async () => ({
          query: body.query,
          tier_one_hits: [],
          encrypted_agent_hits: [
            {
              request_id: 'agent-req-alpha',
              agent_id: 'agent-alpha',
              device_name: 'gpu-alpha',
              ...encA,
            },
            {
              request_id: 'ignored-when-ctx-present',
              e2ee_context: 'agent-req-beta:search',
              agent_id: 'agent-beta',
              device_name: 'gpu-beta',
              ...encB,
            },
          ],
          coverage: { searched: ['agent-alpha', 'agent-beta'], offline: [], timed_out: [], truncated: [] },
        }),
      } as unknown as Response
    }) as unknown as typeof globalThis.fetch

    const res = await searchDirectorySessions('t-search', 'gpu', {
      peerAuthKeysByAgent: {
        'agent-alpha': idA.peerAuthKeyB64,
        'agent-beta': idB.peerAuthKeyB64,
      },
    })
    expect(res.hits).toHaveLength(2)
    expect(res.hits.find((h) => h.session_id === 'sess-alpha')?.line_excerpt).toBe('alpha-decrypted-hit')
    expect(res.hits.find((h) => h.session_id === 'sess-beta')?.line_excerpt).toBe('beta-context-hit')
  })
})
