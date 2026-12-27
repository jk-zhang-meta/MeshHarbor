// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { defineStore } from 'pinia'
import { computed, ref } from 'vue'
import i18n from '@/plugins/i18n'
import {
  publicIngressApi,
  type CreatePublicIngressRouteRequest,
  type PublicIngressDeviceOption,
  type PublicIngressEdgeOption,
  type PublicIngressRoute,
  type UpdatePublicIngressRouteRequest,
} from '@/api/publicIngress'

const DEFAULT_BASE_PUBLIC_URL = 'https://www.itachi.fans/meshharbor'

export interface PublicIngressScopeOpts {
  tenantId?: string
  isPlatformAdmin?: boolean
}

export function buildPublicIngressScopeKey(opts?: {
  tenantId?: string | null
  isPlatformAdmin?: boolean
}): string {
  const scope: 'all' | 'tenant' = opts?.isPlatformAdmin ? 'all' : 'tenant'
  const tenantId = opts?.tenantId?.trim() || ''
  return `${tenantId}:${scope}`
}

export function isStaleRevisionConflictError(
  err: unknown,
  payload?: UpdatePublicIngressRouteRequest,
): boolean {
  if (!err || typeof err !== 'object') return false
  if ((err as { isStaleRevisionConflict?: unknown }).isStaleRevisionConflict === true) {
    return true
  }
  if ((err as { status?: unknown }).status !== 409) return false
  const msg =
    err instanceof Error ? err.message : String((err as { message?: unknown }).message ?? '')
  const mutatesUniqueKey = payload?.slug !== undefined || payload?.custom_domain !== undefined
  if (mutatesUniqueKey && /already in use|already exists|duplicate/i.test(msg)) {
    return false
  }
  return true
}

function makeStaleRevisionConflictError(
  message: string,
): Error & { status: number; isStaleRevisionConflict: boolean } {
  const err = new Error(message) as Error & { status: number; isStaleRevisionConflict: boolean }
  err.status = 409
  err.isStaleRevisionConflict = true
  return err
}

export function isPublicIngressRouteRunning(
  r: Pick<PublicIngressRoute, 'enabled' | 'expired' | 'target_device_online' | 'edge_online'>,
): boolean {
  return Boolean(r.enabled && !r.expired && r.target_device_online && r.edge_online)
}

export const usePublicIngressStore = defineStore('publicIngress', () => {
  const basePublicUrl = ref(DEFAULT_BASE_PUBLIC_URL)
  const baseDomain = ref<string | null>(null)
  const publicPort = ref<number>(443)
  const regionSubdomains = ref<string[]>([])
  const defaultEdgeAgentId = ref<string | null>(null)
  const edges = ref<PublicIngressEdgeOption[]>([])
  const devices = ref<PublicIngressDeviceOption[]>([])
  const routes = ref<PublicIngressRoute[]>([])

  const activeScopeKey = ref<string | null>(null)
  const loadedScopeKey = ref<string | null>(null)
  let activeScopeOpts: PublicIngressScopeOpts | null = null

  const loading = ref(false)
  const saving = ref(false)
  const togglingId = ref<string | null>(null)
  const deletingId = ref<string | null>(null)
  const error = ref<string | null>(null)

  let fetchSeq = 0
  let mutationSeq = 0
  const routeMutationGenById = new Map<string, number>()

  function bumpRouteGen(id: string): number {
    const next = (routeMutationGenById.get(id) ?? 0) + 1
    routeMutationGenById.set(id, next)
    return next
  }

  const scopeReady = computed(
    () =>
      activeScopeKey.value !== null &&
      loadedScopeKey.value === activeScopeKey.value &&
      !loading.value,
  )

  const activeCount = computed(
    () => routes.value.filter(isPublicIngressRouteRunning).length,
  )
  const totalCount = computed(() => routes.value.length)
  const onlineEdgeCount = computed(() => edges.value.filter((e) => e.online).length)
  const totalEdgeCount = computed(() => edges.value.length)
  const defaultEdge = computed<PublicIngressEdgeOption | null>(() => {
    if (defaultEdgeAgentId.value) {
      const hit = edges.value.find((e) => e.agent_id === defaultEdgeAgentId.value)
      if (hit) return hit
    }
    return edges.value.find((e) => e.is_default) ?? edges.value[0] ?? null
  })
  const totalRequests = computed(() =>
    routes.value.reduce((acc, r) => acc + (Number(r.requests_total) || 0), 0),
  )
  const totalBytes = computed(() =>
    routes.value.reduce(
      (acc, r) => acc + (Number(r.bytes_in) || 0) + (Number(r.bytes_out) || 0),
      0,
    ),
  )

  function clearScopeData() {
    baseDomain.value = null
    publicPort.value = 443
    regionSubdomains.value = []
    defaultEdgeAgentId.value = null
    edges.value = []
    devices.value = []
    routes.value = []
    error.value = null
    saving.value = false
    togglingId.value = null
    deletingId.value = null
    routeMutationGenById.clear()
  }

  function assertScopeLoaded(): string {
    if (
      activeScopeKey.value === null ||
      loadedScopeKey.value !== activeScopeKey.value ||
      loading.value
    ) {
      const msg = i18n.global.t('mh.ingress.errors.scopeNotReady')
      error.value = msg
      throw new Error(msg)
    }
    return activeScopeKey.value
  }

  async function fetchAll(
    opts?: PublicIngressScopeOpts,
    internalOpts?: { preserveError?: boolean },
  ) {
    const scope: 'all' | 'tenant' = opts?.isPlatformAdmin ? 'all' : 'tenant'
    const tenantId = opts?.tenantId || undefined
    const scopeKey = buildPublicIngressScopeKey({ tenantId, isPlatformAdmin: opts?.isPlatformAdmin })
    const scopeChanged = activeScopeKey.value !== scopeKey

    activeScopeKey.value = scopeKey
    activeScopeOpts = { tenantId, isPlatformAdmin: opts?.isPlatformAdmin }

    if (scopeChanged) {
      loadedScopeKey.value = null
      clearScopeData()
    } else if (!internalOpts?.preserveError) {
      error.value = null
    }

    const seq = ++fetchSeq
    loading.value = true
    try {
      const [edgesResp, routesResp] = await Promise.all([
        publicIngressApi.listEdges({ tenantId, scope }),
        publicIngressApi.listRoutes({ tenantId, scope }),
      ])
      if (seq !== fetchSeq || activeScopeKey.value !== scopeKey) return
      basePublicUrl.value =
        (routesResp.base_public_url || edgesResp.base_public_url || DEFAULT_BASE_PUBLIC_URL).replace(
          /\/+$/,
          '',
        )
      baseDomain.value = edgesResp.base_domain?.trim() || null
      publicPort.value =
        typeof edgesResp.public_port === 'number' &&
        Number.isInteger(edgesResp.public_port) &&
        edgesResp.public_port >= 1 &&
        edgesResp.public_port <= 65535
          ? edgesResp.public_port
          : 443
      regionSubdomains.value = Array.isArray(edgesResp.region_subdomains)
        ? edgesResp.region_subdomains
            .map((r) => (typeof r === 'string' ? r.trim() : ''))
            .filter(Boolean)
        : []
      defaultEdgeAgentId.value = edgesResp.default_edge_agent_id ?? null
      edges.value = Array.isArray(edgesResp.edges) ? edgesResp.edges : []
      devices.value = Array.isArray(edgesResp.devices) ? edgesResp.devices : []
      routes.value = Array.isArray(routesResp.routes) ? routesResp.routes : []
      routeMutationGenById.clear()
      loadedScopeKey.value = scopeKey
    } catch (e) {
      if (seq !== fetchSeq || activeScopeKey.value !== scopeKey) return
      if (!internalOpts?.preserveError) {
        error.value = e instanceof Error ? e.message : String(e)
      }
    } finally {
      if (seq === fetchSeq && activeScopeKey.value === scopeKey) {
        loading.value = false
      }
    }
  }

  async function handleStaleRevisionConflict(mutationScopeKey: string): Promise<Error> {
    const conflictMsg = i18n.global.t('mh.ingress.errors.conflictStaleRevision')
    if (activeScopeKey.value === mutationScopeKey && activeScopeOpts) {
      try {
        await fetchAll(activeScopeOpts, { preserveError: true })
      } catch {
        // Keep the conflict message visible even if the follow-up refresh fails.
      }
      if (activeScopeKey.value === mutationScopeKey) {
        error.value = conflictMsg
      }
    }
    return makeStaleRevisionConflictError(conflictMsg)
  }

  async function createRoute(payload: CreatePublicIngressRouteRequest): Promise<PublicIngressRoute> {
    const mutationScopeKey = assertScopeLoaded()
    const mySeq = ++mutationSeq
    saving.value = true
    error.value = null
    try {
      const created = await publicIngressApi.createRoute(payload)
      if (activeScopeKey.value === mutationScopeKey) {
        bumpRouteGen(created.id)
        routes.value = [created, ...routes.value.filter((r) => r.id !== created.id)]
      }
      return created
    } catch (e) {
      if (activeScopeKey.value === mutationScopeKey) {
        error.value = e instanceof Error ? e.message : String(e)
      }
      throw e
    } finally {
      if (mySeq === mutationSeq && activeScopeKey.value === mutationScopeKey) {
        saving.value = false
      }
    }
  }

  async function updateRoute(
    id: string,
    payload: UpdatePublicIngressRouteRequest,
  ): Promise<PublicIngressRoute> {
    const mutationScopeKey = assertScopeLoaded()
    const mySeq = ++mutationSeq
    const existing = routes.value.find((r) => r.id === id)
    const reqPayload: UpdatePublicIngressRouteRequest =
      payload.expected_revision !== undefined
        ? payload
        : existing
          ? { ...payload, expected_revision: existing.revision }
          : payload

    saving.value = true
    error.value = null
    try {
      const updated = await publicIngressApi.updateRoute(id, reqPayload)
      if (activeScopeKey.value === mutationScopeKey) {
        bumpRouteGen(id)
        const idx = routes.value.findIndex((r) => r.id === id)
        if (idx >= 0) {
          const next = [...routes.value]
          next[idx] = updated
          routes.value = next
        } else {
          routes.value = [updated, ...routes.value]
        }
      }
      return updated
    } catch (e) {
      if (activeScopeKey.value === mutationScopeKey && isStaleRevisionConflictError(e, reqPayload)) {
        throw await handleStaleRevisionConflict(mutationScopeKey)
      }
      if (activeScopeKey.value === mutationScopeKey) {
        error.value = e instanceof Error ? e.message : String(e)
      }
      throw e
    } finally {
      if (mySeq === mutationSeq && activeScopeKey.value === mutationScopeKey) {
        saving.value = false
      }
    }
  }

  async function toggleRouteEnabled(
    route: PublicIngressRoute,
    nextEnabled: boolean,
  ): Promise<PublicIngressRoute> {
    const mutationScopeKey = assertScopeLoaded()
    const reqPayload: UpdatePublicIngressRouteRequest = {
      enabled: nextEnabled,
      expected_revision: route.revision,
    }
    const prevIdx = routes.value.findIndex((r) => r.id === route.id)
    const prevRoute = prevIdx >= 0 ? routes.value[prevIdx] : null
    const myToggleGen = bumpRouteGen(route.id)
    togglingId.value = route.id
    error.value = null
    if (prevIdx >= 0 && prevRoute) {
      const optimistic = [...routes.value]
      optimistic[prevIdx] = { ...prevRoute, enabled: nextEnabled }
      routes.value = optimistic
    }
    try {
      const updated = await publicIngressApi.updateRoute(route.id, reqPayload)
      if (activeScopeKey.value === mutationScopeKey) {
        bumpRouteGen(route.id)
        const idx = routes.value.findIndex((r) => r.id === route.id)
        if (idx >= 0) {
          const next = [...routes.value]
          next[idx] = updated
          routes.value = next
        }
      }
      return updated
    } catch (e) {
      if (activeScopeKey.value === mutationScopeKey && isStaleRevisionConflictError(e, reqPayload)) {
        throw await handleStaleRevisionConflict(mutationScopeKey)
      }
      if (activeScopeKey.value === mutationScopeKey) {
        if (prevRoute && myToggleGen === routeMutationGenById.get(route.id)) {
          const idx = routes.value.findIndex((r) => r.id === route.id)
          if (idx >= 0) {
            const rolledBack = [...routes.value]
            rolledBack[idx] = prevRoute
            routes.value = rolledBack
          }
        }
        error.value = e instanceof Error ? e.message : String(e)
      }
      throw e
    } finally {
      if (activeScopeKey.value === mutationScopeKey && togglingId.value === route.id) {
        togglingId.value = null
      }
    }
  }

  async function deleteRoute(id: string): Promise<void> {
    const mutationScopeKey = assertScopeLoaded()
    deletingId.value = id
    error.value = null
    try {
      await publicIngressApi.deleteRoute(id)
      if (activeScopeKey.value === mutationScopeKey) {
        bumpRouteGen(id)
        routes.value = routes.value.filter((r) => r.id !== id)
      }
    } catch (e) {
      if (activeScopeKey.value === mutationScopeKey) {
        error.value = e instanceof Error ? e.message : String(e)
      }
      throw e
    } finally {
      if (activeScopeKey.value === mutationScopeKey && deletingId.value === id) {
        deletingId.value = null
      }
    }
  }

  function reset() {
    fetchSeq += 1
    mutationSeq += 1
    routeMutationGenById.clear()
    activeScopeKey.value = null
    loadedScopeKey.value = null
    activeScopeOpts = null
    basePublicUrl.value = DEFAULT_BASE_PUBLIC_URL
    loading.value = false
    clearScopeData()
  }

  return {
    basePublicUrl,
    baseDomain,
    publicPort,
    regionSubdomains,
    defaultEdgeAgentId,
    edges,
    devices,
    routes,
    activeScopeKey,
    loadedScopeKey,
    scopeReady,
    loading,
    saving,
    togglingId,
    deletingId,
    error,
    activeCount,
    totalCount,
    onlineEdgeCount,
    totalEdgeCount,
    defaultEdge,
    totalRequests,
    totalBytes,
    fetchAll,
    createRoute,
    updateRoute,
    toggleRouteEnabled,
    deleteRoute,
    reset,
  }
})
