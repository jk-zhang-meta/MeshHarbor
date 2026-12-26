// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { describe, it, expect } from 'vitest'
import { qualifiedCarrier, edgeSides, participatingCarriers } from '@/utils/mesh'

/**
 * Route-B Unified Shell (MeshHarbor 8.0.0):
 * Desktop now bundles the shared Vue 3 frontend directly, so both Web and Desktop
 * import `ui/src/utils/mesh.ts` directly with zero generated `mesh-util.js` copy.
 */
describe('shared mesh graph helpers (used directly by Web & Desktop)', () => {
  it('computes carrier labels, edge sides, and participating carriers deterministically', () => {
    const ends = [
      { node: 'a', carrier: 'direct', rtt_ms: 4 },
      { node: 'b', carrier: 'relay', relay: 'turn/udp', rtt_ms: 52 },
    ]
    expect(qualifiedCarrier('relay', 'turn/udp')).toBe('relay:turn/udp')
    expect(qualifiedCarrier('direct', 'turn/udp')).toBe('direct')
    expect(edgeSides(ends, 'a', 'b')).toEqual({
      from: ends[0],
      to: ends[1],
      asymmetric: true,
    })
    expect(edgeSides(undefined, 'a', 'b')).toEqual({
      from: undefined,
      to: undefined,
      asymmetric: false,
    })
    expect(participatingCarriers('relay', ends).sort()).toEqual(['direct', 'relay'])
  })
})
