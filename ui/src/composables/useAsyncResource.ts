// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import {
  computed,
  onActivated,
  onBeforeUnmount,
  onDeactivated,
  onMounted,
  readonly,
  ref,
  shallowRef,
  toValue,
  watch,
  type ComputedRef,
  type MaybeRefOrGetter,
  type Ref,
} from 'vue'

interface SwrCacheEntry<T = unknown> {
  data: T
  updatedAt: number
  epoch: number
}

interface SwrInflightEntry<T = unknown> {
  promise: Promise<T>
  controller: AbortController | null
  epoch: number
}

const MAX_CACHE_ENTRIES = 128
const DEFAULT_STALE_TIME_MS = 15_000
const DEFAULT_GC_TIME_MS = 5 * 60_000

const cache = new Map<string, SwrCacheEntry>()
const inflight = new Map<string, SwrInflightEntry>()
const swrEpoch = ref(0)
let resetListenersInstalled = false

function monotonicNow(): number {
  return typeof performance !== 'undefined' && typeof performance.now === 'function'
    ? performance.now()
    : Date.now()
}

function ensureResetListeners(): void {
  if (resetListenersInstalled || typeof window === 'undefined') return
  resetListenersInstalled = true
  const onReset = () => {
    clearAllSwrCaches()
  }
  window.addEventListener('mh:account-cleared', onReset)
  window.addEventListener('mh:session-ended', onReset)
}

function touchCacheEntry<T>(key: string, entry: SwrCacheEntry<T>): void {
  if (cache.has(key)) {
    cache.delete(key)
  }
  cache.set(key, entry)
  while (cache.size > MAX_CACHE_ENTRIES) {
    const oldest = cache.keys().next().value
    if (oldest === undefined) break
    cache.delete(oldest)
  }
}

function pruneExpiredEntries(now: number): void {
  for (const [key, entry] of cache) {
    if (entry.epoch !== swrEpoch.value || now - entry.updatedAt > DEFAULT_GC_TIME_MS) {
      cache.delete(key)
    }
  }
}

export function getSwrEpoch(): number {
  return swrEpoch.value
}

export function clearAllSwrCaches(): void {
  swrEpoch.value += 1
  for (const entry of inflight.values()) {
    entry.controller?.abort()
  }
  inflight.clear()
  cache.clear()
}

export function invalidateSwrPrefix(prefix: string): void {
  for (const key of Array.from(cache.keys())) {
    if (key.startsWith(prefix)) cache.delete(key)
  }
  for (const [key, entry] of Array.from(inflight.entries())) {
    if (key.startsWith(prefix)) {
      entry.controller?.abort()
      inflight.delete(key)
    }
  }
}

export function getCachedResource<T>(key: string): T | undefined {
  ensureResetListeners()
  const entry = cache.get(key)
  if (!entry) return undefined
  const now = monotonicNow()
  if (entry.epoch !== swrEpoch.value || now - entry.updatedAt > DEFAULT_GC_TIME_MS) {
    cache.delete(key)
    return undefined
  }
  // Refresh LRU order.
  touchCacheEntry(key, entry)
  return entry.data as T
}

export function isCachedResourceFresh(key: string, staleTimeMs = DEFAULT_STALE_TIME_MS): boolean {
  ensureResetListeners()
  const entry = cache.get(key)
  if (!entry || entry.epoch !== swrEpoch.value) return false
  const age = monotonicNow() - entry.updatedAt
  return age >= 0 && age < staleTimeMs
}

export function setCachedResource<T>(key: string, data: T): void {
  ensureResetListeners()
  const now = monotonicNow()
  pruneExpiredEntries(now)
  touchCacheEntry(key, {
    data,
    updatedAt: now,
    epoch: swrEpoch.value,
  })
}

export interface FetchSwrOptions {
  staleTimeMs?: number
  force?: boolean
}

/**
 * Stale-While-Revalidate + in-flight deduplication + epoch-fenced fetcher.
 * Concurrent calls for the same key share one network/IPC promise, and results
 * from an older account/session epoch are never written to the cache.
 */
export async function fetchSwr<T>(
  key: string,
  fetcher: (signal?: AbortSignal) => Promise<T>,
  options: FetchSwrOptions = {},
): Promise<T> {
  ensureResetListeners()
  const staleTimeMs = options.staleTimeMs ?? DEFAULT_STALE_TIME_MS
  const force = options.force ?? false
  const startEpoch = swrEpoch.value

  if (!force && isCachedResourceFresh(key, staleTimeMs)) {
    const cached = getCachedResource<T>(key)
    if (cached !== undefined) return cached
  }

  const existing = inflight.get(key)
  if (existing && existing.epoch === startEpoch) {
    return existing.promise as Promise<T>
  }

  const controller = typeof AbortController !== 'undefined' ? new AbortController() : null
  const promise = (async () => {
    const result = await fetcher(controller?.signal)
    if (swrEpoch.value === startEpoch && !controller?.signal.aborted) {
      setCachedResource(key, result)
    }
    return result
  })().finally(() => {
    const current = inflight.get(key)
    if (current && current.promise === promise) {
      inflight.delete(key)
    }
  })

  inflight.set(key, { promise, controller, epoch: startEpoch })
  return promise
}

/** Fire-and-forget cache warmer for hover/pointerdown/idle intent prefetching. */
export function prefetchResource<T>(
  key: string,
  fetcher: (signal?: AbortSignal) => Promise<T>,
  options: FetchSwrOptions = {},
): void {
  if (!key) return
  if (!options.force && isCachedResourceFresh(key, options.staleTimeMs ?? DEFAULT_STALE_TIME_MS)) {
    return
  }
  void fetchSwr(key, fetcher, options).catch(() => {
    // Prefetch failures are intentionally silent; actual route activation surfaces errors.
  })
}

/**
 * Delays showing a skeleton / progress bar until `busy` stays true for at least
 * `delayMs` (default 150ms). Eliminates jarring 0ms loading flashes when local
 * IPC or fast LAN/cache responses settle in < 150ms.
 */
export function useDelayedBusy(
  busy: MaybeRefOrGetter<boolean>,
  delayMs = 150,
): Readonly<Ref<boolean>> {
  const visible = ref(false)
  let timer: ReturnType<typeof setTimeout> | null = null

  const clear = () => {
    if (timer !== null) {
      clearTimeout(timer)
      timer = null
    }
  }

  const sync = (isBusy: boolean) => {
    clear()
    if (!isBusy) {
      visible.value = false
      return
    }
    if (delayMs <= 0) {
      visible.value = true
      return
    }
    timer = setTimeout(() => {
      timer = null
      if (Boolean(toValue(busy))) {
        visible.value = true
      }
    }, delayMs)
  }

  watch(() => Boolean(toValue(busy)), sync, { immediate: true })
  onDeactivated(() => {
    clear()
    visible.value = false
  })
  onActivated(() => {
    sync(Boolean(toValue(busy)))
  })
  onBeforeUnmount(clear)

  return readonly(visible)
}

export interface UseAsyncResourceOptions<T> {
  initialValue?: T
  staleTimeMs?: number
  skeletonDelayMs?: number
  refreshBarDelayMs?: number
  immediate?: boolean
  revalidateOnActivate?: boolean
  /** Keep stale data visible on transient refresh errors instead of wiping the screen. */
  keepPreviousData?: boolean
}

export interface UseAsyncResourceReturn<T> {
  data: Ref<T | undefined>
  error: Ref<string>
  isLoading: ComputedRef<boolean>
  isRefreshing: ComputedRef<boolean>
  showSkeleton: Readonly<Ref<boolean>>
  showRefreshBar: Readonly<Ref<boolean>>
  hasData: ComputedRef<boolean>
  refresh: (force?: boolean) => Promise<T | undefined>
  mutateOptimistic: <R = void>(
    updater: (current: T | undefined) => T,
    commit: () => Promise<R>,
  ) => Promise<R>
}

/**
 * Reactive SWR resource composable for instant frame-0 paint from cache,
 * silent background revalidation, 150ms delayed skeletons, KeepAlive activation
 * refresh, and deterministic optimistic updates with rollback.
 */
export function useAsyncResource<T>(
  keySource: MaybeRefOrGetter<string | null | undefined>,
  fetcher: (signal?: AbortSignal) => Promise<T>,
  options: UseAsyncResourceOptions<T> = {},
): UseAsyncResourceReturn<T> {
  ensureResetListeners()
  const staleTimeMs = options.staleTimeMs ?? DEFAULT_STALE_TIME_MS
  const skeletonDelayMs = options.skeletonDelayMs ?? 150
  const refreshBarDelayMs = options.refreshBarDelayMs ?? 250
  const revalidateOnActivate = options.revalidateOnActivate ?? true
  const keepPreviousData = options.keepPreviousData ?? true

  const data = shallowRef<T | undefined>(options.initialValue) as Ref<T | undefined>
  const error = ref('')
  const fetching = ref(false)
  const initializedForKey = ref<string | null>(null)
  let active = true
  let hasBeenDeactivated = false
  let disposed = false
  let requestSeq = 0
  let mutationSeq = 0

  const hydrateFromCache = (key: string | null | undefined): boolean => {
    if (!key) return false
    const cached = getCachedResource<T>(key)
    if (cached !== undefined) {
      data.value = cached
      initializedForKey.value = key
      return true
    }
    return false
  }

  // Hydrate synchronously before first paint when cache is already warm.
  hydrateFromCache(toValue(keySource))

  const hasData = computed(() => data.value !== undefined)
  const isLoading = computed(() => fetching.value && !hasData.value)
  const isRefreshing = computed(() => fetching.value && hasData.value)
  const showSkeleton = useDelayedBusy(isLoading, skeletonDelayMs)
  const showRefreshBar = useDelayedBusy(isRefreshing, refreshBarDelayMs)

  const refresh = async (force = false): Promise<T | undefined> => {
    if (disposed) return data.value
    const key = toValue(keySource)
    if (!key) {
      if (!keepPreviousData) data.value = options.initialValue
      return data.value
    }

    const hadCached = hydrateFromCache(key)
    if (!force && hadCached && isCachedResourceFresh(key, staleTimeMs)) {
      error.value = ''
      return data.value
    }

    const mySeq = ++requestSeq
    const myEpoch = swrEpoch.value
    fetching.value = true
    error.value = ''

    try {
      const result = await fetchSwr(key, fetcher, { staleTimeMs, force })
      if (disposed || mySeq !== requestSeq || myEpoch !== swrEpoch.value) {
        return data.value
      }
      if (toValue(keySource) !== key) return data.value
      data.value = result
      initializedForKey.value = key
      return result
    } catch (e: unknown) {
      if (disposed || mySeq !== requestSeq || myEpoch !== swrEpoch.value) {
        return data.value
      }
      if (e instanceof Error && e.name === 'AbortError') return data.value
      error.value = e instanceof Error ? e.message : String(e || 'Request failed')
      if (!keepPreviousData) {
        data.value = options.initialValue
      }
      return data.value
    } finally {
      if (!disposed && mySeq === requestSeq) {
        fetching.value = false
      }
    }
  }

  const mutateOptimistic = async <R = void>(
    updater: (current: T | undefined) => T,
    commit: () => Promise<R>,
  ): Promise<R> => {
    const key = toValue(keySource)
    const prev = data.value
    const myMutation = ++mutationSeq
    const myEpoch = swrEpoch.value
    const next = updater(prev)
    data.value = next
    if (key) setCachedResource(key, next)
    error.value = ''
    try {
      return await commit()
    } catch (e: unknown) {
      if (myMutation === mutationSeq && myEpoch === swrEpoch.value) {
        data.value = prev
        if (key && prev !== undefined) setCachedResource(key, prev)
      }
      error.value = e instanceof Error ? e.message : String(e || 'Operation failed')
      throw e
    }
  }

  watch(
    () => [toValue(keySource), swrEpoch.value] as const,
    ([nextKey, nextEpoch], [prevKey, prevEpoch]) => {
      if (nextEpoch !== prevEpoch) {
        data.value = options.initialValue
        initializedForKey.value = null
        error.value = ''
      } else if (nextKey !== prevKey && !keepPreviousData) {
        data.value = options.initialValue
      }
      if (!active) return
      if (nextKey) {
        hydrateFromCache(nextKey)
        if (options.immediate !== false) {
          void refresh(false)
        }
      }
    },
    { immediate: false },
  )

  onMounted(() => {
    active = true
    if (options.immediate !== false && toValue(keySource)) {
      void refresh(false)
    }
  })

  onActivated(() => {
    active = true
    if (!hasBeenDeactivated) return
    if (revalidateOnActivate && toValue(keySource)) {
      void refresh(false)
    }
  })

  onDeactivated(() => {
    active = false
    hasBeenDeactivated = true
  })

  onBeforeUnmount(() => {
    disposed = true
    active = false
    requestSeq += 1
  })

  return {
    data,
    error,
    isLoading,
    isRefreshing,
    showSkeleton,
    showRefreshBar,
    hasData,
    refresh,
    mutateOptimistic,
  }
}
