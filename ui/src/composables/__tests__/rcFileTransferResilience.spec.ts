// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { describe, expect, it } from 'vitest'
import {
  ADAPTIVE_PACE_INITIAL_BPS,
  ADAPTIVE_PACE_MAX_BPS,
  ADAPTIVE_PACE_MIN_BPS,
  AdaptiveStripePacer,
  computeSafeChunkSlice,
  createTransferCheckpointStore,
  tryOpenOpfsStreamingSink,
} from '../../utils/rcFileTransferResilience'

describe('rcFileTransferResilience', () => {
  it('computes safe >2 GiB chunk slices without overflow', () => {
    const fiveGiB = 5 * 1024 * 1024 * 1024
    const s1 = computeSafeChunkSlice(fiveGiB, 3 * 1024 * 1024 * 1024, 16 * 1024)
    expect(s1).toEqual({
      start: 3 * 1024 * 1024 * 1024,
      end: 3 * 1024 * 1024 * 1024 + 16 * 1024,
      length: 16 * 1024,
    })

    const tail = computeSafeChunkSlice(fiveGiB, fiveGiB - 512, 16 * 1024)
    expect(tail).toEqual({
      start: fiveGiB - 512,
      end: fiveGiB,
      length: 512,
    })

    expect(() => computeSafeChunkSlice(fiveGiB, fiveGiB + 1, 16 * 1024)).toThrow(RangeError)
  })

  it('scales AdaptiveStripePacer above 2 MiB/s on clean credits and backs off on halvings', () => {
    const pacer = new AdaptiveStripePacer(1000)
    expect(pacer.currentRateBps).toBe(ADAPTIVE_PACE_INITIAL_BPS)
    expect(pacer.currentRateBps).toBeGreaterThan(2 * 1024 * 1024)

    for (let i = 0; i < 20; i++) {
      pacer.onCreditReplenish(0, 0, 256 * 1024)
    }
    expect(pacer.currentRateBps).toBe(ADAPTIVE_PACE_MAX_BPS)

    // Receiver window halving backs off cleanly toward floor.
    const before = pacer.currentRateBps
    pacer.onCreditReplenish(1, 0, 256 * 1024)
    expect(pacer.currentRateBps).toBeLessThan(before)
    expect(pacer.currentRateBps).toBeGreaterThanOrEqual(ADAPTIVE_PACE_MIN_BPS)

    // Token consumption returns 0 when burst tokens available and positive wait when exhausted.
    expect(pacer.tryConsume(16 * 1024, 1000)).toBe(0)
  })

  it('persists, reloads, lists, and prunes transfer checkpoints safely without IndexedDB', async () => {
    const store = createTransferCheckpointStore()
    await store.save({
      transferId: 'tx-x14-1',
      direction: 'upload',
      agentId: 'agent-a',
      path: '/data/big.iso',
      name: 'big.iso',
      totalSize: 5 * 1024 * 1024 * 1024,
      sha256: 'a'.repeat(64),
      bytesCompleted: 128 * 1024 * 1024,
      stripeOffsets: { 0: 64 * 1024 * 1024, 1: 64 * 1024 * 1024 },
      updatedAtMs: 1_000,
    })

    const loaded = await store.load('tx-x14-1')
    expect(loaded).not.toBeNull()
    expect(loaded?.bytesCompleted).toBe(128 * 1024 * 1024)
    expect(loaded?.stripeOffsets[1]).toBe(64 * 1024 * 1024)

    const listed = await store.list('agent-a')
    expect(listed.length).toBe(1)

    const prunedNone = await store.pruneExpired(2_000, 10_000)
    expect(prunedNone).toBe(0)

    const prunedOne = await store.pruneExpired(20_000, 10_000)
    expect(prunedOne).toBe(1)
    expect(await store.load('tx-x14-1')).toBeNull()
  })

  it('returns null gracefully from tryOpenOpfsStreamingSink when OPFS is unavailable', async () => {
    const sink = await tryOpenOpfsStreamingSink('dl-test', 'movie.mkv')
    expect(sink).toBeNull()
  })
})
