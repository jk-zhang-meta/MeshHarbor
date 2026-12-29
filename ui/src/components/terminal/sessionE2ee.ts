// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
/**
 * Browser WebCrypto P-256 ECDH + HKDF-SHA256 + AES-256-GCM end-to-end
 * encryption for MeshHarbor Terminal WSS streams and one-shot recording
 * events, exports, and two-tier recording search replies.
 *
 * Every domain label, HKDF info/salt, nonce layout, and AEAD AAD byte matches
 * `crates/localapi/src/session_stream.rs` byte-for-byte so the coordinating
 * server remains strictly an opaque relay with zero plaintext visibility.
 */
import { deviceKeyPoint, verifyPeerAuth } from '@/utils/peerAuth'

const utf8 = new TextEncoder()

export const SESSION_E2EE_INFO_C2S_PREFIX = utf8.encode('meshharbor-session-e2ee:c2s:')
export const SESSION_E2EE_INFO_S2C_PREFIX = utf8.encode('meshharbor-session-e2ee:s2c:')
export const SESSION_E2EE_HANDSHAKE_LABEL = utf8.encode('meshharbor-session-e2ee-hs:')
export const SESSION_E2EE_NONCE_C2S_PREFIX = new Uint8Array([0x43, 0x32, 0x53, 0x00]) // "C2S\0"
export const SESSION_E2EE_NONCE_S2C_PREFIX = new Uint8Array([0x53, 0x32, 0x43, 0x00]) // "S2C\0"

export const RECORDING_E2EE_INFO_PREFIX = utf8.encode('meshharbor-recording-e2ee:')
export const RECORDING_E2EE_HANDSHAKE_LABEL = utf8.encode('meshharbor-recording-e2ee-hs:')
export const RECORDING_E2EE_NONCE_PREFIX = new Uint8Array([0x52, 0x45, 0x43, 0x00]) // "REC\0"

export const enum CipherDirection {
  ClientToAgent = 1,
  AgentToClient = 2,
}

export interface CipherHandshakePayload {
  role: 'client' | 'agent'
  pub_key_b64: string
  nonce_b64: string
  peer_auth_sig_b64?: string | null
}

export interface EphemeralE2eeKeypair {
  privateKey: CryptoKey
  publicKey: CryptoKey
  pubBytes: Uint8Array<ArrayBuffer>
  pubKeyB64: string
  nonceBytes: Uint8Array<ArrayBuffer>
  nonceB64: string
}

export interface OneShotEncryptedEnvelope {
  agent_pub_b64: string
  agent_nonce_b64: string
  peer_auth_sig_b64?: string | null
  ciphertext_b64: string
}

export interface SessionStreamE2eeChannel {
  readonly peerAuthVerified: boolean
  readonly lastInboundSeq: () => bigint
  encryptClientFrame(innerFrameBytes: Uint8Array): Promise<{
    seq: bigint
    payload: Uint8Array<ArrayBuffer>
  }>
  decryptAgentPayload(cipherPayload: Uint8Array): Promise<{
    seq: bigint
    plaintext: Uint8Array<ArrayBuffer>
  }>
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i

export function isValidUuid(raw: string): boolean {
  return UUID_RE.test(raw.trim())
}

function subtle(): SubtleCrypto {
  const s = globalThis.crypto?.subtle
  if (!s) {
    throw new Error('WebCrypto is unavailable: secure context required for terminal E2EE')
  }
  return s
}

function toOwnedBytes(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(bytes.byteLength)
  out.set(bytes)
  return out
}

function concatBytes(...parts: Uint8Array[]): Uint8Array<ArrayBuffer> {
  let total = 0
  for (const p of parts) total += p.byteLength
  const out = new Uint8Array(total)
  let offset = 0
  for (const p of parts) {
    out.set(p, offset)
    offset += p.byteLength
  }
  return out
}

function u64BeBytes(value: bigint): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(8)
  new DataView(out.buffer).setBigUint64(0, value, false)
  return out
}

export function uuidStringToBytes(uuid: string): Uint8Array<ArrayBuffer> {
  const clean = uuid.trim()
  if (!isValidUuid(clean)) {
    throw new Error(`Invalid UUID for E2EE binding: ${uuid}`)
  }
  const hex = clean.replace(/-/g, '')
  const out = new Uint8Array(16)
  for (let i = 0; i < 16; i += 1) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16)
  }
  return out
}

export function toStandardBase64(bytes: Uint8Array): string {
  let bin = ''
  const chunk = 0x8000
  for (let i = 0; i < bytes.byteLength; i += chunk) {
    bin += String.fromCharCode(...bytes.subarray(i, Math.min(i + chunk, bytes.byteLength)))
  }
  return btoa(bin)
}

export function fromStandardBase64(b64: string): Uint8Array<ArrayBuffer> | null {
  if (typeof b64 !== 'string') return null
  const trimmed = b64.trim()
  if (!trimmed) return new Uint8Array(0)
  try {
    const bin = atob(trimmed)
    const out = new Uint8Array(bin.length)
    for (let i = 0; i < bin.length; i += 1) {
      out[i] = bin.charCodeAt(i)
    }
    return out
  } catch {
    return null
  }
}

export function sessionE2eeModeByte(mode: string): number {
  const norm = mode.trim().toLowerCase()
  if (norm === 'watch' || norm === 'observer') return 2
  if (norm === 'replay') return 3
  return 1
}

export async function generateEphemeralE2eeKeypair(): Promise<EphemeralE2eeKeypair> {
  const pair = (await subtle().generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, [
    'deriveBits',
  ])) as CryptoKeyPair
  const rawPub = new Uint8Array(await subtle().exportKey('raw', pair.publicKey))
  if (rawPub.byteLength !== 65 || rawPub[0] !== 0x04) {
    throw new Error('Unexpected P-256 ephemeral public key shape')
  }
  const pubBytes = toOwnedBytes(rawPub)
  const nonceBytes = new Uint8Array(16)
  globalThis.crypto.getRandomValues(nonceBytes)
  return {
    privateKey: pair.privateKey,
    publicKey: pair.publicKey,
    pubBytes,
    pubKeyB64: toStandardBase64(pubBytes),
    nonceBytes,
    nonceB64: toStandardBase64(nonceBytes),
  }
}

export function buildSessionHandshakeTranscript(args: {
  streamIdBytes: Uint8Array
  sessionIdBytes: Uint8Array
  modeByte: number
  clientPubBytes: Uint8Array
  agentPubBytes: Uint8Array
  clientNonceBytes: Uint8Array
  agentNonceBytes: Uint8Array
}): Uint8Array<ArrayBuffer> {
  return concatBytes(
    SESSION_E2EE_HANDSHAKE_LABEL,
    args.streamIdBytes,
    args.sessionIdBytes,
    new Uint8Array([args.modeByte & 0xff]),
    args.clientPubBytes,
    args.agentPubBytes,
    args.clientNonceBytes,
    args.agentNonceBytes,
  )
}

export function buildRecordingHandshakeTranscript(args: {
  context: string
  clientPubBytes: Uint8Array
  agentPubBytes: Uint8Array
  clientNonceBytes: Uint8Array
  agentNonceBytes: Uint8Array
}): Uint8Array<ArrayBuffer> {
  return concatBytes(
    RECORDING_E2EE_HANDSHAKE_LABEL,
    utf8.encode(args.context),
    args.clientPubBytes,
    args.agentPubBytes,
    args.clientNonceBytes,
    args.agentNonceBytes,
  )
}

export function encodeCipherPayloadBody(
  direction: CipherDirection,
  seq: bigint,
  ciphertext: Uint8Array,
): Uint8Array<ArrayBuffer> {
  return concatBytes(new Uint8Array([direction]), u64BeBytes(seq), ciphertext)
}

export function decodeCipherPayloadBody(payload: Uint8Array): {
  direction: CipherDirection
  seq: bigint
  ciphertext: Uint8Array<ArrayBuffer>
} {
  if (payload.byteLength < 9 + 16) {
    throw new Error('CipherPayload truncated (requires 9-byte header + 16-byte AEAD tag)')
  }
  const dirByte = payload[0]
  if (dirByte !== CipherDirection.ClientToAgent && dirByte !== CipherDirection.AgentToClient) {
    throw new Error(`Unknown CipherDirection byte: ${String(dirByte)}`)
  }
  const dv = new DataView(payload.buffer, payload.byteOffset, payload.byteLength)
  const seq = dv.getBigUint64(1, false)
  return {
    direction: dirByte as CipherDirection,
    seq,
    ciphertext: toOwnedBytes(payload.subarray(9)),
  }
}

function decodeUncompressedP256Point(b64: string, label: string): Uint8Array<ArrayBuffer> {
  const bytes = fromStandardBase64(b64)
  if (!bytes || bytes.byteLength !== 65 || bytes[0] !== 0x04) {
    throw new Error(`Invalid ${label} P-256 uncompressed public point`)
  }
  return bytes
}

function decodeNonce16(b64: string, label: string): Uint8Array<ArrayBuffer> {
  const bytes = fromStandardBase64(b64)
  if (!bytes || bytes.byteLength !== 16) {
    throw new Error(`Invalid ${label} 16-byte nonce`)
  }
  return bytes
}

async function deriveSharedSecretBits(
  clientPrivateKey: CryptoKey,
  agentPubBytes: Uint8Array<ArrayBuffer>,
): Promise<Uint8Array<ArrayBuffer>> {
  const agentPubKey = await subtle().importKey(
    'raw',
    agentPubBytes,
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    [],
  )
  const bits = await subtle().deriveBits(
    { name: 'ECDH', public: agentPubKey },
    clientPrivateKey,
    256,
  )
  return new Uint8Array(bits)
}

async function deriveAesGcmKeyFromHkdf(
  sharedSecret: Uint8Array<ArrayBuffer>,
  salt: Uint8Array<ArrayBuffer>,
  info: Uint8Array<ArrayBuffer>,
  usages: KeyUsage[],
): Promise<CryptoKey> {
  const hkdfKey = await subtle().importKey('raw', sharedSecret, 'HKDF', false, ['deriveKey'])
  return subtle().deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt, info },
    hkdfKey,
    { name: 'AES-GCM', length: 256 },
    false,
    usages,
  )
}

/**
 * Complete the browser half of a terminal WSS E2EE handshake after receiving
 * the agent's `CipherHandshake { role: "agent", ... }` frame.
 */
export async function establishSessionE2eeChannel(args: {
  clientKeypair: EphemeralE2eeKeypair
  agentHandshake: CipherHandshakePayload
  streamId: string
  sessionId: string
  mode: string
  peerAuthKey?: string | null
}): Promise<SessionStreamE2eeChannel> {
  if (args.agentHandshake.role !== 'agent') {
    throw new Error(`Unexpected CipherHandshake role: ${String(args.agentHandshake.role)}`)
  }

  const streamIdBytes = uuidStringToBytes(args.streamId)
  const sessionIdBytes = uuidStringToBytes(args.sessionId)
  const modeByte = sessionE2eeModeByte(args.mode)
  const agentPubBytes = decodeUncompressedP256Point(args.agentHandshake.pub_key_b64, 'agent')
  const agentNonceBytes = decodeNonce16(args.agentHandshake.nonce_b64, 'agent')

  let peerAuthVerified = false
  const hasKnownKey = Boolean(args.peerAuthKey && deviceKeyPoint(args.peerAuthKey))
  const sig =
    typeof args.agentHandshake.peer_auth_sig_b64 === 'string' &&
    args.agentHandshake.peer_auth_sig_b64.trim().length > 0
      ? args.agentHandshake.peer_auth_sig_b64.trim()
      : null
  if (hasKnownKey && args.peerAuthKey) {
    if (!sig) {
      throw new Error('Agent E2EE handshake missing required peer-auth signature')
    }
    const transcript = buildSessionHandshakeTranscript({
      streamIdBytes,
      sessionIdBytes,
      modeByte,
      clientPubBytes: args.clientKeypair.pubBytes,
      agentPubBytes,
      clientNonceBytes: args.clientKeypair.nonceBytes,
      agentNonceBytes,
    })
    const ok = await verifyPeerAuth(args.peerAuthKey, transcript, sig)
    if (!ok) {
      throw new Error('Agent E2EE handshake peer-auth signature verification failed')
    }
    peerAuthVerified = true
  }

  const sharedSecret = await deriveSharedSecretBits(args.clientKeypair.privateKey, agentPubBytes)
  const salt = concatBytes(args.clientKeypair.nonceBytes, agentNonceBytes)
  const bindingSuffix = concatBytes(streamIdBytes, sessionIdBytes, new Uint8Array([modeByte]))
  const infoC2s = concatBytes(SESSION_E2EE_INFO_C2S_PREFIX, bindingSuffix)
  const infoS2c = concatBytes(SESSION_E2EE_INFO_S2C_PREFIX, bindingSuffix)

  const [keyC2s, keyS2c] = await Promise.all([
    deriveAesGcmKeyFromHkdf(sharedSecret, salt, infoC2s, ['encrypt']),
    deriveAesGcmKeyFromHkdf(sharedSecret, salt, infoS2c, ['decrypt']),
  ])

  let nextC2sSeq = 1n
  let lastS2cSeq = 0n

  return {
    peerAuthVerified,
    lastInboundSeq: () => lastS2cSeq,
    async encryptClientFrame(innerFrameBytes: Uint8Array) {
      const seq = nextC2sSeq
      nextC2sSeq += 1n
      const seqBytes = u64BeBytes(seq)
      const nonce = concatBytes(SESSION_E2EE_NONCE_C2S_PREFIX, seqBytes)
      const aad = concatBytes(
        streamIdBytes,
        sessionIdBytes,
        new Uint8Array([modeByte, CipherDirection.ClientToAgent]),
        seqBytes,
      )
      const ctBuf = await subtle().encrypt(
        { name: 'AES-GCM', iv: nonce, additionalData: aad, tagLength: 128 },
        keyC2s,
        toOwnedBytes(innerFrameBytes),
      )
      const payload = encodeCipherPayloadBody(
        CipherDirection.ClientToAgent,
        seq,
        new Uint8Array(ctBuf),
      )
      return { seq, payload }
    },
    async decryptAgentPayload(cipherPayload: Uint8Array) {
      const decoded = decodeCipherPayloadBody(cipherPayload)
      if (decoded.direction !== CipherDirection.AgentToClient) {
        throw new Error(`Invalid inbound CipherDirection: ${decoded.direction}`)
      }
      if (decoded.seq <= lastS2cSeq) {
        throw new Error(
          `Replayed or out-of-order inbound CipherPayload seq=${decoded.seq} (last=${lastS2cSeq})`,
        )
      }
      const seqBytes = u64BeBytes(decoded.seq)
      const nonce = concatBytes(SESSION_E2EE_NONCE_S2C_PREFIX, seqBytes)
      const aad = concatBytes(
        streamIdBytes,
        sessionIdBytes,
        new Uint8Array([modeByte, CipherDirection.AgentToClient]),
        seqBytes,
      )
      const ptBuf = await subtle().decrypt(
        { name: 'AES-GCM', iv: nonce, additionalData: aad, tagLength: 128 },
        keyS2c,
        decoded.ciphertext,
      )
      lastS2cSeq = decoded.seq
      return {
        seq: decoded.seq,
        plaintext: new Uint8Array(ptBuf),
      }
    },
  }
}

/**
 * Decrypt a one-shot E2EE recording events, recording export, or recording search
 * payload locally inside the browser using WebCrypto P-256 ECDH + HKDF-SHA256 +
 * AES-256-GCM.
 */
export async function decryptOneShotRecordingJson<T = Record<string, unknown>>(args: {
  clientKeypair: EphemeralE2eeKeypair
  envelope: OneShotEncryptedEnvelope
  context: string
  peerAuthKey?: string | null
}): Promise<T> {
  const agentPubBytes = decodeUncompressedP256Point(args.envelope.agent_pub_b64, 'recording agent')
  const agentNonceBytes = decodeNonce16(args.envelope.agent_nonce_b64, 'recording agent')
  const ciphertext = fromStandardBase64(args.envelope.ciphertext_b64)
  if (!ciphertext || ciphertext.byteLength < 16) {
    throw new Error('Invalid or truncated recording E2EE ciphertext')
  }

  const hasKnownKey = Boolean(args.peerAuthKey && deviceKeyPoint(args.peerAuthKey))
  const sig =
    typeof args.envelope.peer_auth_sig_b64 === 'string' &&
    args.envelope.peer_auth_sig_b64.trim().length > 0
      ? args.envelope.peer_auth_sig_b64.trim()
      : null
  if (hasKnownKey && args.peerAuthKey) {
    if (!sig) {
      throw new Error('Recording E2EE envelope missing required peer-auth signature')
    }
    const transcript = buildRecordingHandshakeTranscript({
      context: args.context,
      clientPubBytes: args.clientKeypair.pubBytes,
      agentPubBytes,
      clientNonceBytes: args.clientKeypair.nonceBytes,
      agentNonceBytes,
    })
    const ok = await verifyPeerAuth(args.peerAuthKey, transcript, sig)
    if (!ok) {
      throw new Error('Recording E2EE peer-auth signature verification failed')
    }
  }

  const sharedSecret = await deriveSharedSecretBits(args.clientKeypair.privateKey, agentPubBytes)
  const salt = concatBytes(args.clientKeypair.nonceBytes, agentNonceBytes)
  const info = concatBytes(RECORDING_E2EE_INFO_PREFIX, utf8.encode(args.context))
  const key = await deriveAesGcmKeyFromHkdf(sharedSecret, salt, info, ['decrypt'])
  const nonce = concatBytes(RECORDING_E2EE_NONCE_PREFIX, u64BeBytes(1n))
  const ptBuf = await subtle().decrypt(
    { name: 'AES-GCM', iv: nonce, additionalData: info, tagLength: 128 },
    key,
    ciphertext,
  )
  const decodedText = new TextDecoder('utf-8', { fatal: false }).decode(new Uint8Array(ptBuf))
  return JSON.parse(decodedText) as T
}
