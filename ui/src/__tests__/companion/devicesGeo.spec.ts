// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { describe, expect, it } from 'vitest'
import { formatDeviceLocation, formatDeviceZone } from '@/utils/deviceLocation'

/**
 * Route-B Unified Shell (MeshHarbor 8.0.0):
 * Desktop and Web share the exact same Vue 3 components and `deviceLocation.ts`
 * formatters (no duplicate vanilla `src/front/devices.js` copy to drift!).
 */
describe('Unified Devices Location & Zone formatting (shared by Web & Desktop)', () => {
  it('formats Public IP, deduplicated location, and Auto vs Pinned logical zone badges consistently', () => {
    const cnPinned = formatDeviceLocation({
      public_ip: '203.0.113.45',
      country_code: 'CN',
      country: '中国',
      region: '广东省',
      city: '深圳市',
    })
    expect(cnPinned.countryCode).toBe('CN')
    expect(cnPinned.locationText).toBe('中国 · 广东省 · 深圳市')
    expect(cnPinned.publicIp).toBe('203.0.113.45')

    const cnZone = formatDeviceZone({
      pinned_zone_id: 'cn',
      effective_zone_id: 'cn',
      effective_zone_name: 'CN 区',
      zone_source: 'pinned',
    })
    expect(cnZone.zoneLabel).toBe('CN 区')
    expect(cnZone.pinned).toBe(true)

    const sgAuto = formatDeviceLocation({
      public_ip: '198.51.100.10',
      country_code: 'SG',
      country: '新加坡',
      region: '新加坡',
      city: '新加坡',
    })
    expect(sgAuto.countryCode).toBe('SG')
    expect(sgAuto.locationText).toBe('新加坡')

    const offline = formatDeviceLocation({
      public_ip: null,
      country_code: null,
      country: null,
      region: null,
      city: null,
    })
    expect(offline.hasAny).toBe(false)
    expect(formatDeviceZone({ pinned_zone_id: null, effective_zone_id: null }).hasZone).toBe(false)
  })
})
