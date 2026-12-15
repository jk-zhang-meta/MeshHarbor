// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { createPinia, setActivePinia } from 'pinia'

vi.mock('@/api/client', () => ({
  api: {
    get: vi.fn(),
    post: vi.fn(),
    put: vi.fn(),
    delete: vi.fn(),
  },
}))

import { api } from '@/api/client'
import { useStatsStore } from '@/stores/stats'
import { useTenantStore } from '@/stores/tenant'

const mockApi = api as unknown as { get: ReturnType<typeof vi.fn> }

describe('stats store', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    vi.clearAllMocks()
  })

  it('fetchOverview caches the payload and hits the tenant path', async () => {
    const payload = {
      enabled: true,
      machines: { online: 2, total: 5 },
      spark_machines: [{ t: 1_700_000_000, online: 2 }],
    }
    mockApi.get.mockResolvedValueOnce(payload)
    const store = useStatsStore()
    const out = await store.fetchOverview('t1')
    expect(mockApi.get).toHaveBeenCalledWith('/tenant/t1/stats/overview')
    expect(out).toEqual(payload)
    expect(store.overview?.machines?.online).toBe(2)
  })

  it('fetchOverview swallows errors into null (404 = hidden panel, never a throw into the dashboard)', async () => {
    mockApi.get.mockRejectedValueOnce(new Error('HTTP 404'))
    const store = useStatsStore()
    const out = await store.fetchOverview('t1')
    expect(out).toBeNull()
    expect(store.overview).toBeNull()
    expect(store.error).toContain('404')
  })

  it('range queries interpolate query params per client convention', async () => {
    mockApi.get.mockResolvedValue({ enabled: true, series: [] })
    const store = useStatsStore()
    await store.fetchMachines('t1', '7d')
    expect(mockApi.get).toHaveBeenCalledWith('/tenant/t1/stats/machines?range=7d')
    await store.fetchTunnels('t1', '30d')
    expect(mockApi.get).toHaveBeenCalledWith('/tenant/t1/stats/tunnels?range=30d')
    await store.fetchRelayHistory('us-east', '24h')
    expect(mockApi.get).toHaveBeenCalledWith('/admin/stats/relay/history?region=us-east&range=24h')
    await store.fetchAdminMachines('t9', '1y')
    expect(mockApi.get).toHaveBeenCalledWith('/admin/stats/machines?tenant_id=t9&range=1y')
  })

  it('fetchRelayCurrent caches for the realtime poll', async () => {
    const payload = {
      enabled: true,
      regions: [{ id: 'us-east', enabled: true, monitored: true, busy: false }],
    }
    mockApi.get.mockResolvedValueOnce(payload)
    const store = useStatsStore()
    await store.fetchRelayCurrent()
    expect(mockApi.get).toHaveBeenCalledWith('/admin/stats/relay/current')
    expect(store.relayCurrent?.regions?.[0]?.id).toBe('us-east')
  })

  it('prevents late Tenant A overview/mesh resolve or reject from overwriting Tenant B (P1-25)', async () => {
    const tenantStore = useTenantStore()
    tenantStore.current = { id: 'ten_a', name: 'A', slug: 'a' }
    const store = useStatsStore()

    let resolveOverviewA!: (v: unknown) => void
    let rejectMeshA!: (e: Error) => void
    mockApi.get
      .mockReturnValueOnce(new Promise((r) => { resolveOverviewA = r }))
      .mockReturnValueOnce(new Promise((_, rej) => { rejectMeshA = rej }))
      .mockResolvedValueOnce({ enabled: true, machines: { online: 7, total: 9 } })
      .mockResolvedValueOnce({ enabled: true, nodes: [{ id: 'node-b1' }], edges: [] })

    const pOverviewA = store.fetchOverview('ten_a')
    const pMeshA = store.fetchMesh('ten_a')

    // Switch active tenant A -> B while A's requests are in flight.
    tenantStore.current = { id: 'ten_b', name: 'B', slug: 'b' }
    await Promise.all([store.fetchOverview('ten_b'), store.fetchMesh('ten_b')])

    expect(store.overview?.machines).toEqual({ online: 7, total: 9 })
    expect(store.overviewTenantId).toBe('ten_b')
    expect(store.mesh?.nodes?.[0]?.id).toBe('node-b1')
    expect(store.meshTenantId).toBe('ten_b')

    // Delayed Tenant A success + failure settle after Tenant B — both must be ignored!
    resolveOverviewA({ enabled: true, machines: { online: 1, total: 1 } })
    rejectMeshA(new Error('HTTP 404'))
    await Promise.all([pOverviewA, pMeshA])

    expect(store.overview?.machines).toEqual({ online: 7, total: 9 })
    expect(store.overviewTenantId).toBe('ten_b')
    expect(store.mesh?.nodes?.[0]?.id).toBe('node-b1')
    expect(store.meshTenantId).toBe('ten_b')
    expect(store.error).toBeNull()
  })

  it('clears cached Tenant A stats immediately on tenant switch and rejects detached Tenant A calls (P1-25)', async () => {
    const tenantStore = useTenantStore()
    tenantStore.current = { id: 'ten_a', name: 'A', slug: 'a' }
    const store = useStatsStore()

    mockApi.get
      .mockResolvedValueOnce({ enabled: true, machines: { online: 3, total: 4 } })
      .mockResolvedValueOnce({ enabled: true, nodes: [{ id: 'node-a1' }], edges: [] })
    await Promise.all([store.fetchOverview('ten_a'), store.fetchMesh('ten_a')])
    expect(store.overviewTenantId).toBe('ten_a')
    expect(store.meshTenantId).toBe('ten_a')

    // Switching tenant clears old-tenant cached snapshots synchronously.
    tenantStore.current = { id: 'ten_b', name: 'B', slug: 'b' }
    expect(store.overview).toBeNull()
    expect(store.mesh).toBeNull()
    expect(store.overviewTenantId).toBeNull()
    expect(store.meshTenantId).toBeNull()

    // Detached Tenant A call while Tenant B is active must not issue HTTP calls.
    const callsBefore = mockApi.get.mock.calls.length
    expect(await store.fetchOverview('ten_a')).toBeNull()
    expect(await store.fetchMesh('ten_a')).toBeNull()
    expect(mockApi.get.mock.calls.length).toBe(callsBefore)
  })
})
