// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
/**
 * Desktop WebView WebCrypto P-256 ECDH + HKDF-SHA256 + AES-256-GCM one-shot
 * decryptor for recording events, exports, and two-tier recording search.
 *
 * Wire constants match `crates/localapi/src/session_stream.rs`,
 * `agents/meshharbord/src/ssh_persist/e2ee.rs`, and
 * `ui/src/components/terminal/sessionE2ee.ts` byte-for-byte.
 */

const utf8 = new TextEncoder()

export const RECORDING_E2EE_INFO_PREFIX = utf8.encode('meshharbor-recording-e2ee:')
export const RECORDING_E2EE_HANDSHAKE_LABEL = utf8.encode('meshharbor-recording-e2ee-hs:')
export const RECORDING_E2EE_NONCE_PREFIX = new Uint8Array([0x52, 0x45, 0x43, 0x00]) // "REC\0"

export interface EphemeralE2eeKeypair {
  privateKey: CryptoKey
  pubBytes: Uint8Array<ArrayBuffer>
  pubKeyB64: string
  nonceBytes: Uint8Array<ArrayBuffer>
  nonceB64: string
}

export interface OneShotEncryptedEnvelope {
  request_id?: string
  e2ee_context?: string | null
  agent_pub_b64: string
  agent_nonce_b64: string
  peer_auth_sig_b64?: string | null
  ciphertext_b64: string
}

function subtle(): SubtleCrypto {
  const s = globalThis.crypto?.subtle
  if (!s) {
    throw new Error('WebCrypto is unavailable for recording E2EE')
  }
  return s
}

function concatBytes(...parts: Uint8Array[]): Uint8Array<ArrayBuffer> {
  let total = 0
  for (const p of parts) total += p.byteLength
  const out = new Uint8Array(total)
  let off = 0
  for (const p of parts) {
    out.set(p, off)
    off += p.byteLength
  }
  return out
}

function u64BeBytes(value: bigint): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(8)
  new DataView(out.buffer).setBigUint64(0, value, false)
  return out
}

function toStandardBase64(bytes: Uint8Array): string {
  let bin = ''
  const chunk = 0x8000
  for (let i = 0; i < bytes.byteLength; i += chunk) {
    bin += String.fromCharCode(...bytes.subarray(i, Math.min(i + chunk, bytes.byteLength)))
  }
  return btoa(bin)
}

function fromStandardBase64(b64: string): Uint8Array<ArrayBuffer> | null {
  if (typeof b64 !== 'string') return null
  const trimmed = b64.trim()
  if (!trimmed) return new Uint8Array(0)
  try {
    const bin = atob(trimmed)
    const out = new Uint8Array(bin.length)
    for (let i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i)
    return out
  } catch {
    return null
  }
}

function fromBase64Url(raw: string): Uint8Array<ArrayBuffer> | null {
  const clean = raw.trim().replace(/-/g, '+').replace(/_/g, '/')
  const pad = clean.length % 4 === 0 ? '' : '='.repeat(4 - (clean.length % 4))
  return fromStandardBase64(clean + pad)
}

function parseDeviceKeyPoint(key: unknown): Uint8Array<ArrayBuffer> | null {
  if (typeof key !== 'string' || key.length !== 88 || !/^[A-Za-z0-9+/]+={0,2}$/.test(key)) {
    return null
  }
  const bytes = fromStandardBase64(key)
  if (!bytes || bytes.byteLength !== 65 || bytes[0] !== 0x04) return null
  return bytes
}

export async function generateEphemeralE2eeKeypair(): Promise<EphemeralE2eeKeypair> {
  const pair = (await subtle().generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, [
    'deriveBits',
  ])) as CryptoKeyPair
  const rawPub = new Uint8Array(await subtle().exportKey('raw', pair.publicKey))
  if (rawPub.byteLength !== 65 || rawPub[0] !== 0x04) {
    throw new Error('Unexpected P-256 ephemeral public key shape')
  }
  const pubBytes = new Uint8Array(rawPub.byteLength)
  pubBytes.set(rawPub)
  const nonceBytes = new Uint8Array(16)
  globalThis.crypto.getRandomValues(nonceBytes)
  return {
    privateKey: pair.privateKey,
    pubBytes,
    pubKeyB64: toStandardBase64(pubBytes),
    nonceBytes,
    nonceB64: toStandardBase64(nonceBytes),
  }
}

export function extractOneShotEnvelope(raw: unknown): OneShotEncryptedEnvelope | null {
  if (!raw || typeof raw !== 'object') return null
  const outer = raw as Record<string, unknown>
  const candidates: Record<string, unknown>[] = [outer]
  if (outer.encrypted && typeof outer.encrypted === 'object' && !Array.isArray(outer.encrypted)) {
    candidates.push(outer.encrypted as Record<string, unknown>)
  }
  if (outer.envelope && typeof outer.envelope === 'object' && !Array.isArray(outer.envelope)) {
    candidates.push(outer.envelope as Record<string, unknown>)
  }
  for (const rec of candidates) {
    if (
      typeof rec.agent_pub_b64 !== 'string' ||
      !rec.agent_pub_b64.trim() ||
      typeof rec.agent_nonce_b64 !== 'string' ||
      !rec.agent_nonce_b64.trim() ||
      typeof rec.ciphertext_b64 !== 'string' ||
      !rec.ciphertext_b64.trim()
    ) {
      continue
    }
    const reqId =
      (typeof rec.request_id === 'string' && rec.request_id.trim()) ||
      (typeof outer.request_id === 'string' && outer.request_id.trim()) ||
      undefined
    const ctx =
      (typeof rec.e2ee_context === 'string' && rec.e2ee_context.trim()) ||
      (typeof outer.e2ee_context === 'string' && outer.e2ee_context.trim()) ||
      null
    return {
      request_id: reqId,
      e2ee_context: ctx,
      agent_pub_b64: rec.agent_pub_b64,
      agent_nonce_b64: rec.agent_nonce_b64,
      peer_auth_sig_b64: typeof rec.peer_auth_sig_b64 === 'string' ? rec.peer_auth_sig_b64 : null,
      ciphertext_b64: rec.ciphertext_b64,
    }
  }
  return null
}

export async function decryptOneShotRecordingJson<T = Record<string, unknown>>(args: {
  clientKeypair: EphemeralE2eeKeypair
  envelope: OneShotEncryptedEnvelope
  context: string
  peerAuthKey?: string | null
}): Promise<T> {
  const agentPubBytes = fromStandardBase64(args.envelope.agent_pub_b64)
  if (!agentPubBytes || agentPubBytes.byteLength !== 65 || agentPubBytes[0] !== 0x04) {
    throw new Error('Invalid recording agent P-256 uncompressed public point')
  }
  const agentNonceBytes = fromStandardBase64(args.envelope.agent_nonce_b64)
  if (!agentNonceBytes || agentNonceBytes.byteLength !== 16) {
    throw new Error('Invalid recording agent 16-byte nonce')
  }
  const ciphertext = fromStandardBase64(args.envelope.ciphertext_b64)
  if (!ciphertext || ciphertext.byteLength < 16) {
    throw new Error('Invalid or truncated recording E2EE ciphertext')
  }

  const knownKeyPoint = parseDeviceKeyPoint(args.peerAuthKey)
  if (knownKeyPoint) {
    const sigRaw =
      typeof args.envelope.peer_auth_sig_b64 === 'string'
        ? args.envelope.peer_auth_sig_b64.trim()
        : ''
    if (!sigRaw) {
      throw new Error('Recording E2EE envelope missing required peer-auth signature')
    }
    const sigBytes = fromBase64Url(sigRaw)
    if (!sigBytes || sigBytes.byteLength !== 64) {
      throw new Error('Invalid recording E2EE peer-auth signature length')
    }
    const transcript = concatBytes(
      RECORDING_E2EE_HANDSHAKE_LABEL,
      utf8.encode(args.context),
      args.clientKeypair.pubBytes,
      agentPubBytes,
      args.clientKeypair.nonceBytes,
      agentNonceBytes,
    )
    const verifyKey = await subtle().importKey(
      'raw',
      knownKeyPoint,
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['verify'],
    )
    const ok = await subtle().verify(
      { name: 'ECDSA', hash: 'SHA-256' },
      verifyKey,
      sigBytes,
      transcript,
    )
    if (!ok) {
      throw new Error('Recording E2EE peer-auth signature verification failed')
    }
  }

  const agentPubKey = await subtle().importKey(
    'raw',
    agentPubBytes,
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    [],
  )
  const sharedBits = await subtle().deriveBits(
    { name: 'ECDH', public: agentPubKey },
    args.clientKeypair.privateKey,
    256,
  )
  const hkdfKey = await subtle().importKey('raw', new Uint8Array(sharedBits), 'HKDF', false, [
    'deriveKey',
  ])
  const salt = concatBytes(args.clientKeypair.nonceBytes, agentNonceBytes)
  const info = concatBytes(RECORDING_E2EE_INFO_PREFIX, utf8.encode(args.context))
  const aesKey = await subtle().deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt, info },
    hkdfKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['decrypt'],
  )
  const nonce = concatBytes(RECORDING_E2EE_NONCE_PREFIX, u64BeBytes(1n))
  const ptBuf = await subtle().decrypt(
    { name: 'AES-GCM', iv: nonce, additionalData: info, tagLength: 128 },
    aesKey,
    ciphertext,
  )
  const decoded = new TextDecoder('utf-8', { fatal: false }).decode(new Uint8Array(ptBuf))
  return JSON.parse(decoded) as T
}
