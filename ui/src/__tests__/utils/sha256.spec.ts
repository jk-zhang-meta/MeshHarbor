// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { describe, expect, it } from 'vitest'
import { StreamingSha256, hashBlobSha256Hex } from '@/utils/sha256'

function deterministicBytes(len: number): Uint8Array {
  const out = new Uint8Array(len)
  let x = 0x12345678
  for (let i = 0; i < len; i += 1) {
    x = (Math.imul(x, 1664525) + 1013904223) >>> 0
    out[i] = (x >>> 24) & 0xff
  }
  return out
}

async function webCryptoSha256Hex(data: Uint8Array): Promise<string> {
  const digest = await globalThis.crypto.subtle.digest(
    'SHA-256',
    data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength) as ArrayBuffer,
  )
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('')
}

describe('StreamingSha256 & hashBlobSha256Hex', () => {
  it('matches standard FIPS 180-4 test vectors', () => {
    const empty = new StreamingSha256()
    expect(empty.digestHex()).toBe(
      'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    )

    const abc = new StreamingSha256()
    abc.update(new TextEncoder().encode('abc'))
    expect(abc.digestHex()).toBe(
      'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
    )

    // 448-bit / 56-byte boundary (forces an extra padding block)
    const block56 = new StreamingSha256()
    block56.update(
      new TextEncoder().encode('abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq'),
    )
    expect(block56.digestHex()).toBe(
      '248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1',
    )
  })

  it('produces identical digests across arbitrary chunk boundaries and reset()', async () => {
    const payload = deterministicBytes(3 * 1024 * 1024 + 137) // > 3 MiB
    const expected = await webCryptoSha256Hex(payload)

    const h = new StreamingSha256()
    // Feed uneven chunk sizes including 1-byte, 63-byte, 64-byte, 65-byte, 64 KiB, 512 KiB
    const steps = [1, 7, 56, 63, 64, 65, 1021, 65536, 524288]
    let pos = 0
    let si = 0
    while (pos < payload.length) {
      const n = Math.min(steps[si % steps.length]!, payload.length - pos)
      h.update(payload.subarray(pos, pos + n))
      pos += n
      si += 1
    }
    expect(h.digestHex()).toBe(expected)

    // Calling digestHex() twice is non-destructive; reset() starts clean.
    expect(h.digestHex()).toBe(expected)
    h.reset()
    h.update(new TextEncoder().encode('abc'))
    expect(h.digestHex()).toBe(
      'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
    )
  })

  it('hashBlobSha256Hex handles whole blobs and byte prefixes accurately', async () => {
    const payload = deterministicBytes(2 * 1024 * 1024 + 519)
    const blob = new Blob([payload.buffer as ArrayBuffer])

    expect(await hashBlobSha256Hex(blob)).toBe(await webCryptoSha256Hex(payload))
    expect(await hashBlobSha256Hex(blob, 0)).toBe(
      'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    )
    expect(await hashBlobSha256Hex(blob, 256 * 1024)).toBe(
      await webCryptoSha256Hex(payload.subarray(0, 256 * 1024)),
    )
    expect(await hashBlobSha256Hex(blob, 1_500_003)).toBe(
      await webCryptoSha256Hex(payload.subarray(0, 1_500_003)),
    )
  })
})
