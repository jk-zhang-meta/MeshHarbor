// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { createPinia, setActivePinia } from 'pinia'
import { useDeviceStore, type DeviceRow } from '@/stores/devices'
import { useTenantStore } from '@/stores/tenant'

vi.mock('@/api/client', () => ({
  api: {
    get: vi.fn(),
    post: vi.fn(),
    put: vi.fn(),
    delete: vi.fn(),
    upload: vi.fn(),
  },
}))

import { api } from '@/api/client'
const mockApi = api as unknown as { get: ReturnType<typeof vi.fn> }

const TENANT = 'tid1'

function makeRow(overrides: Partial<DeviceRow> = {}): DeviceRow {
  return {
    kind: 'agent',
    id: 'a1',
    owner_user_id: 'u1',
    name: 'Box',
    machine_id: 'm1',
    os: 'linux',
    version: '0.3.0',
    status: 'online',
    presence: 'online',
    is_online: true,
    last_seen_at: '2026-08-26T00:00:00Z',
    created_at: '2026-08-01T00:00:00Z',
    ...overrides,
  }
}

function envelope(items: DeviceRow[], overrides: Record<string, unknown> = {}) {
  return {
    items,
    total: items.length,
    page: 1,
    per_page: 25,
    total_pages: 1,
    ...overrides,
  }
}

describe('devices store', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    vi.clearAllMocks()
  })

  it('builds the query string from opts (q trimmed, empties dropped)', async () => {
    mockApi.get.mockResolvedValue(envelope([makeRow()]))
    const s = useDeviceStore()
    await s.fetchDevices(TENANT, {
      page: 2,
      perPage: 50,
      q: '  vienna ',
      sort: 'name',
      dir: 'desc',
      kind: 'agent',
    })
    expect(mockApi.get).toHaveBeenCalledWith(
      `/tenant/${TENANT}/device?page=2&per_page=50&q=vienna&sort=name&dir=desc&kind=agent`,
    )
    expect(s.items).toHaveLength(1)
  })

  it('omits q entirely when blank', async () => {
    mockApi.get.mockResolvedValue(envelope([]))
    const s = useDeviceStore()
    await s.fetchDevices(TENANT, { q: '   ' })
    const url = mockApi.get.mock.calls[0]![0] as string
    expect(url).not.toContain('q=')
  })

  it('adopts the server envelope (total/page/per_page/total_pages)', async () => {
    mockApi.get.mockResolvedValue(
      envelope([makeRow()], { total: 42, page: 3, per_page: 10, total_pages: 5 }),
    )
    const s = useDeviceStore()
    await s.fetchDevices(TENANT)
    expect(s.total).toBe(42)
    expect(s.page).toBe(3)
    expect(s.perPage).toBe(10)
    expect(s.totalPages).toBe(5)
  })

  it('a stale response never clobbers a newer one', async () => {
    let resolveSlow!: (v: unknown) => void
    const slow = new Promise((r) => (resolveSlow = r))
    mockApi.get.mockReturnValueOnce(slow) // fetch #1 hangs
    mockApi.get.mockResolvedValueOnce(envelope([makeRow({ id: 'new' })])) // fetch #2 wins
    const s = useDeviceStore()
    const p1 = s.fetchDevices(TENANT, { page: 1 })
    await s.fetchDevices(TENANT, { page: 2 })
    expect(s.items[0]!.id).toBe('new')
    resolveSlow(envelope([makeRow({ id: 'stale' })]))
    await p1
    expect(s.items[0]!.id).toBe('new')
  })

  it('applyPresence patches agent rows in place and ignores unknown ids', () => {
    const s = useDeviceStore()
    s.items = [
      makeRow({ id: 'a1', presence: 'online', is_online: true }),
      makeRow({ id: 't1', kind: 'tunnel_client' }),
    ]
    s.applyPresence([
      { agent_id: 'a1', presence: 'offline' },
      { agent_id: 'ghost', presence: 'online' },
      // A tunnel client id must never match (kind-guarded).
      { agent_id: 't1', presence: 'offline' },
    ])
    expect(s.items[0]!.presence).toBe('offline')
    expect(s.items[0]!.is_online).toBe(false)
    expect(s.items[1]!.presence).toBe('online')
  })

  it('patchRow merges fields into the matching row', () => {
    const s = useDeviceStore()
    s.items = [makeRow({ id: 'a1', name: 'Old' })]
    s.patchRow({ id: 'a1', name: 'New', tags: ['x'] })
    expect(s.items[0]!.name).toBe('New')
    expect(s.items[0]!.tags).toEqual(['x'])
    s.patchRow({ id: 'nope', name: 'Ignored' })
    expect(s.items).toHaveLength(1)
  })

  it('forwards multi-dimensional filter params and stores pre-pagination facets', async () => {
    const facets = {
      total: 10,
      online: 6,
      stale: 1,
      offline: 3,
      owned: 8,
      invited: 1,
      ephemeral: 1,
      vpn_nodes: 3,
      vpn_exits: 2,
      vpn_entries: 1,
      relay_nodes: 2,
      gpu_servers: 1,
      outdated: 4,
      with_overlay: 9,
      without_overlay: 1,
      os_counts: [{ value: 'linux', count: 6 }],
      country_counts: [{ value: 'JP', label: 'Japan', count: 2 }],
      zone_counts: [{ value: 'ap-jp', label: 'Tokyo', count: 2 }],
      tag_counts: [{ value: 'prod', count: 5 }],
    }
    mockApi.get.mockResolvedValue(envelope([makeRow({ vpn_role: 'exit', is_relay: true, is_outdated: true })], { facets }))
    const s = useDeviceStore()
    await s.fetchDevices(TENANT, {
      page: 1,
      perPage: 25,
      presence: 'unhealthy',
      access: 'invited',
      os: 'linux',
      role: 'vpn_exit',
      versionState: 'outdated',
      version: '0.7',
      country: 'JP',
      zone: 'ap-jp',
      tag: 'prod,gpu',
      scope: 'tenant',
    })
    const url = mockApi.get.mock.calls[0]![0] as string
    expect(url).toContain('presence=unhealthy')
    expect(url).toContain('access=invited')
    expect(url).toContain('os=linux')
    expect(url).toContain('role=vpn_exit')
    expect(url).toContain('version_state=outdated')
    expect(url).toContain('version=0.7')
    expect(url).toContain('country=JP')
    expect(url).toContain('zone=ap-jp')
    expect(url).toContain('tag=prod%2Cgpu')
    expect(url).toContain('scope=tenant')
    expect(s.facets).toEqual(facets)
  })

  it('forwards access=guest and role=management and preserves is_guest, is_management_device, and facets.access', async () => {
    const facets = {
      total: 5,
      online: 4,
      stale: 0,
      offline: 1,
      owned: 3,
      invited: 0,
      ephemeral: 0,
      vpn_nodes: 0,
      vpn_exits: 0,
      vpn_entries: 0,
      relay_nodes: 0,
      gpu_servers: 0,
      outdated: 0,
      with_overlay: 5,
      without_overlay: 0,
      os_counts: [{ value: 'linux', count: 5 }],
      country_counts: [],
      zone_counts: [],
      tag_counts: [],
      access: [
        { value: 'owned', count: 3 },
        { value: 'guest', count: 2 },
      ],
    }
    mockApi.get.mockResolvedValue(
      envelope(
        [
          makeRow({ id: 'g1', name: 'guest-box', is_guest: true }),
          makeRow({ id: 'm1', name: 'mgr-box', is_management_device: true }),
        ],
        { facets },
      ),
    )
    const s = useDeviceStore()
    await s.fetchDevices(TENANT, {
      access: 'guest',
      role: 'management',
    })
    const url = mockApi.get.mock.calls[0]![0] as string
    expect(url).toContain('access=guest')
    expect(url).toContain('role=management')
    expect(s.items[0]!.is_guest).toBe(true)
    expect(s.items[1]!.is_management_device).toBe(true)
    expect(s.facets?.access).toEqual([
      { value: 'owned', count: 3 },
      { value: 'guest', count: 2 },
    ])
  })

  it('replaces complete snapshots cleanly so removed optional fields disappear while preserving newer name_sync (P1-30)', async () => {
    const s = useDeviceStore()
    const newerSync = { revision: '3', acked_revision: '3', event_seq: '9', state: 'synced' as const }
    const olderSync = { revision: '2', acked_revision: null, event_seq: '7', state: 'pending' as const }
    s.items = [
      makeRow({
        id: 'a1',
        name: 'fresh-name',
        name_sync: newerSync,
        display_name: 'Old Label',
        tags: ['prod'],
        gpu_server: true,
        vpn_role: 'exit',
      }),
    ]

    mockApi.get.mockResolvedValueOnce(
      envelope([
        makeRow({
          id: 'a1',
          name: 'stale-name',
          name_sync: olderSync,
          // tags, display_name, gpu_server, vpn_role omitted by server
        }),
      ]),
    )

    const committed = await s.fetchDevices(TENANT)
    expect(committed).toBe(true)
    const row = s.items[0]!
    expect(row.tags).toBeUndefined()
    expect(row.display_name).toBeUndefined()
    expect(row.gpu_server).toBeUndefined()
    expect(row.vpn_role).toBeUndefined()
    expect(row.name).toBe('fresh-name')
    expect(row.name_sync).toEqual(newerSync)
  })

  it('bumps presenceDirtySeq on real presence changes and off-page agents but skips no-op patches (P1-23)', () => {
    const s = useDeviceStore()
    s.items = [makeRow({ id: 'a1', presence: 'online', is_online: true })]
    expect(s.presenceDirtySeq).toBe(0)

    // No-op transition on visible row does not bump.
    s.applyPresence([{ agent_id: 'a1', presence: 'online' }])
    expect(s.presenceDirtySeq).toBe(0)

    // Real transition bumps.
    s.applyPresence([{ agent_id: 'a1', presence: 'offline' }])
    expect(s.presenceDirtySeq).toBe(1)

    // Off-page agent transition also bumps so filtered grids & facets reconcile.
    s.applyPresence([{ agent_id: 'offpage-1', presence: 'online' }])
    expect(s.presenceDirtySeq).toBe(2)
  })

  it('ignores detached fetches for a non-current tenant without superseding active tenant fetch (P1-24)', async () => {
    const tenantStore = useTenantStore()
    tenantStore.current = { id: 'ten_b', name: 'B', slug: 'b' }
    let resolveB!: (v: unknown) => void
    mockApi.get.mockReturnValueOnce(
      new Promise((r) => {
        resolveB = r
      }),
    )

    const s = useDeviceStore()
    const pB = s.fetchDevices('ten_b')
    const detached = await s.fetchDevices('ten_a')
    expect(detached).toBe(false)
    expect(mockApi.get).toHaveBeenCalledTimes(1)

    resolveB(envelope([makeRow({ id: 'b1', tenant_id: 'ten_b' })]))
    expect(await pB).toBe(true)
    expect(s.items.map((r) => r.id)).toEqual(['b1'])
  })

  it('parses platform_admin_active (true / false / omitted -> null) and resets on tenant switch', async () => {
    const s = useDeviceStore()
    expect(s.platformAdminActive).toBeNull()

    mockApi.get.mockResolvedValueOnce(envelope([makeRow()], { platform_admin_active: true }))
    await s.fetchDevices('ten_a')
    expect(s.platformAdminActive).toBe(true)

    mockApi.get.mockResolvedValueOnce(envelope([makeRow()], { platform_admin_active: false }))
    await s.fetchDevices('ten_a')
    expect(s.platformAdminActive).toBe(false)

    // Omitted by older servers / legacy mocks -> null.
    mockApi.get.mockResolvedValueOnce(envelope([makeRow()]))
    await s.fetchDevices('ten_a')
    expect(s.platformAdminActive).toBeNull()

    // Switching tenants resets platformAdminActive to null while the new tenant loads.
    mockApi.get.mockResolvedValueOnce(envelope([makeRow()], { platform_admin_active: true }))
    await s.fetchDevices('ten_a')
    expect(s.platformAdminActive).toBe(true)

    let resolveTenantB!: (v: unknown) => void
    mockApi.get.mockReturnValueOnce(new Promise((r) => (resolveTenantB = r)))
    const pB = s.fetchDevices('ten_b')
    expect(s.platformAdminActive).toBeNull()
    resolveTenantB(envelope([makeRow({ tenant_id: 'ten_b' })], { platform_admin_active: false }))
    await pB
    expect(s.platformAdminActive).toBe(false)
  })
})
