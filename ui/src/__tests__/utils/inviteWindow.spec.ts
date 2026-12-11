// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { describe, expect, it } from 'vitest'
import { formatSpan, inviteFacts } from '@/utils/inviteWindow'

const MIN = 60_000
const HOUR = 60 * MIN
const WIN = { joined_at: '2026-12-01T00:00:00Z', access_until: '2026-12-31T12:00:00Z' }
const UNTIL = Date.parse(WIN.access_until)

describe('inviteFacts', () => {
  it('reads nothing from a missing or unreadable window', () => {
    expect(inviteFacts(undefined)).toBeNull()
    expect(inviteFacts(null)).toBeNull()
    expect(inviteFacts({ joined_at: 'garbage', access_until: WIN.access_until })).toBeNull()
    expect(inviteFacts({ joined_at: WIN.joined_at, access_until: '' })).toBeNull()
  })

  it('gives join, end, the whole length and what is left at the moment asked', () => {
    const f = inviteFacts(WIN, Date.parse('2026-12-11T06:00:00Z'))!
    expect(f.total).toBe('30 d 12 h')
    expect(f.remaining).toBe('20 d 6 h')
    expect(f.joined).toContain('2026')
    expect(f.ends).toContain('2026')
    expect(f.expired).toBe(false)
    expect(f.endingSoon).toBe(false)
  })

  it('turns amber in the last hour and says ended once the deadline passed', () => {
    const soon = inviteFacts(WIN, UNTIL - 30 * MIN)!
    expect(soon.remaining).toBe('30 min')
    expect(soon.endingSoon).toBe(true)
    expect(soon.expired).toBe(false)
    expect(inviteFacts(WIN, UNTIL - 2 * HOUR)!.endingSoon).toBe(false)

    const past = inviteFacts(WIN, UNTIL + MIN)!
    expect(past.remaining).toBe('Ended')
    expect(past.expired).toBe(true)
    expect(past.endingSoon).toBe(false)
  })
})

describe('formatSpan', () => {
  it('uses the largest two units and never shows 0 min while time is left', () => {
    expect(formatSpan(3 * 86_400_000 + 4 * HOUR + 59 * MIN)).toBe('3 d 4 h')
    expect(formatSpan(5 * HOUR + 12 * MIN)).toBe('5 h 12 min')
    expect(formatSpan(7 * MIN + 30_000)).toBe('7 min')
    expect(formatSpan(20_000)).toBe('1 min')
    expect(formatSpan(0)).toBe('0 min')
    expect(formatSpan(-5 * MIN)).toBe('0 min')
  })
})
