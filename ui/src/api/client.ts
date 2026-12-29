// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { appPath, appRoutePath } from '@/utils/deployment'
import router from '@/plugins/router'
import i18n from '@/plugins/i18n'
import { useSnackbar } from '@/composables/useSnackbar'
import { clearSignedIn } from '@/api/session'
import { currentPlatformView } from '@/api/platformView'

const BASE_URL = appPath('/api')

const AUTH_PATHS = ['/auth/login', '/auth/register', '/auth/refresh', '/oauth/']
const VIEW_HEADER = 'X-MeshHarbor-View'
export const EXPECTED_PRINCIPAL_HEADER = 'X-Expected-Principal-Id'

// Monotonic client-side auth epoch + optional live principal resolver so
// principal-fenced requests (e.g. clipboard pushes carrying `X-Expected-Principal-Id`)
// can NEVER be retried under a different account after a 401 token refresh!
let clientAuthEpoch = 0
let clientPrincipalResolver: (() => string | null) | null = null

export function getClientAuthEpoch(): number {
  return clientAuthEpoch
}

export function bumpClientAuthEpoch(): number {
  clientAuthEpoch += 1
  return clientAuthEpoch
}

export function setClientPrincipalResolver(resolver: (() => string | null) | null): void {
  clientPrincipalResolver = resolver
}

if (typeof window !== 'undefined') {
  const onAuthReset = () => {
    clientAuthEpoch += 1
  }
  window.addEventListener('mh:account-cleared', onAuthReset)
  window.addEventListener('mh:session-ended', onAuthReset)
}

function findHeaderIgnoreCase(headers: Record<string, string>, target: string): string | null {
  const lower = target.toLowerCase()
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === lower && typeof v === 'string' && v.trim().length > 0) {
      return v.trim()
    }
  }
  return null
}

// Only cookie-authenticated management APIs participate. In particular,
// public consent links, sign-in callbacks and shared-device links do not.
function isManagementRequest(path: string): boolean {
  if (!path.startsWith('/') || path.startsWith('//') || path.includes('\\')) return false
  const url = new URL(`${BASE_URL}${path}`, location.origin)
  return url.origin === location.origin && url.pathname.startsWith(`${BASE_URL}/`) &&
    /^\/(?:tenant|admin|auth\/(?:me|approval)|public-ingress|platform)(?:\/|$)/.test(url.pathname.slice(BASE_URL.length)) &&
    ![...url.searchParams.keys()].some(key => /token/i.test(key))
}

export interface RequestOptions {
  method?: string
  body?: unknown
  headers?: Record<string, string>
  signal?: AbortSignal
  expectedPrincipalId?: string | null
  expectedAccountEpoch?: number
}

function abortError(): Error {
  if (typeof DOMException !== 'undefined') {
    return new DOMException('The operation was aborted.', 'AbortError')
  }
  const err = new Error('The operation was aborted.')
  err.name = 'AbortError'
  return err
}

function raceWithSignal<T>(promise: Promise<T>, signal?: AbortSignal): Promise<T> {
  if (!signal) return promise
  if (signal.aborted) return Promise.reject(abortError())
  return new Promise<T>((resolve, reject) => {
    const onAbort = () => reject(abortError())
    signal.addEventListener('abort', onAbort, { once: true })
    promise.then(
      (v) => {
        signal.removeEventListener('abort', onAbort)
        resolve(v)
      },
      (e) => {
        signal.removeEventListener('abort', onAbort)
        reject(e)
      },
    )
  })
}

class ApiError extends Error {
  constructor(
    public status: number,
    public data: unknown,
  ) {
    // Prefer the server's explanation. Every ApiError variant serialises as
    // `{error, message}` (crates/api/src/error.rs), and call sites almost
    // universally render `(e as Error).message` straight into a form error —
    // so without this the user sees "API error 403" where the server took the
    // trouble to say WHICH permission it refused.
    super(
      (data as Record<string, string> | null)?.message ||
        i18n.global.t('mh.api.httpError', { status }),
    )
  }
}

function sanitizeRedirect(raw: unknown): string | null {
  if (typeof raw !== 'string') return null
  const trimmed = raw.trim()
  if (!trimmed || !trimmed.startsWith('/')) return null
  if (trimmed.startsWith('//') || trimmed.includes('\\')) return null
  if (/[\u0000-\u001f\u007f]/.test(trimmed)) return null
  const pathOnly = trimmed.split(/[?#]/, 1)[0]
  if (pathOnly.includes(':')) return null
  try {
    const resolved = new URL(trimmed, 'https://meshharbor.local')
    if (resolved.origin !== 'https://meshharbor.local') return null
    return resolved.pathname + resolved.search + resolved.hash
  } catch {
    return null
  }
}

function isSafePostLoginTarget(path: string | null): path is string {
  return Boolean(
    path &&
      path !== '/' &&
      !/^\/(login|register|oauth\/callback)(?:[/?#]|$)/.test(path),
  )
}

function resolveCurrentReturnTarget(): string | null {
  const current = router.currentRoute?.value
  if (current?.meta?.guest) return null
  const fromRoute =
    current?.meta?.auth && current.fullPath ? sanitizeRedirect(current.fullPath) : null
  if (isSafePostLoginTarget(fromRoute)) return fromRoute

  // Fall back to window.location when an early 401 arrives before Vue Router
  // finishes populating currentRoute (e.g. START_LOCATION) or when fullPath is
  // absent.
  if (
    (!current?.fullPath || (current.fullPath === '/' && !current.name)) &&
    typeof window !== 'undefined' &&
    window.location
  ) {
    const routePath = appRoutePath(window.location.pathname)
    const fromWindow = routePath
      ? sanitizeRedirect(`${routePath}${window.location.search}${window.location.hash}`)
      : null
    if (isSafePostLoginTarget(fromWindow)) return fromWindow
  }
  return null
}

/**
 * End the session locally after the server has rejected it.
 *
 * Only clears the local hint — the cookie is `HttpOnly`, so the SERVER has to
 * expire it, which is what `/auth/logout` is for. This path is the involuntary
 * one (the credential was already refused), so there is nothing left to revoke.
 */
function endSessionLocally(): void {
  const current = router.currentRoute?.value
  const safeTarget = resolveCurrentReturnTarget()
  if (safeTarget) {
    try {
      sessionStorage.setItem('pending_redirect', safeTarget)
    } catch {
      /* storage may be unavailable; login query still preserves safeTarget */
    }
  }
  clearSignedIn()
  window.dispatchEvent(new Event('mh:session-ended'))
  if (current?.name === 'login') return
  if (safeTarget) {
    router.push({ name: 'login', query: { redirect: safeTarget } })
  } else {
    router.push({ name: 'login' })
  }
}

/**
 * Leave the tenant in the URL, keeping the session.
 *
 * FR-82 — the answer to the ONE case the old "any GET 403 ⇒ log out" rule
 * was defending: membership revoked, or a tenant switched underneath, so
 * every read in this org 403s and the page would otherwise sit there broken.
 * That is a tenant-scope problem, not an authentication one — the credential
 * is fine and the user is still signed in to every OTHER org they belong to,
 * so the correct destination is the org picker, not `/login`.
 *
 * Guarded against a redundant push: several in-flight requests for the same
 * dead tenant all land here, and the dashboard is not tenant-scoped, so
 * arriving once is enough to stop the traffic that got us here.
 */
function leaveTenant(): void {
  if (router.currentRoute.value.name === 'dashboard') return
  // Say why. An unexplained bounce to the org picker is the same confusion
  // the old logout caused, one screen further in — and this is the one case
  // where the user genuinely needs to know something changed.
  const { showError } = useSnackbar()
  showError(i18n.global.t('mh.api.notAMember'))
  router.push({ name: 'dashboard' })
}

/**
 * Turn a 429 into something a user can act on. The server sends `Retry-After`
 * in seconds; without it we can only say "too many requests".
 */
export function rateLimitMessage(resp: Response, data: unknown): string {
  const serverMessage = (data as Record<string, string> | null)?.message
  if (serverMessage) return serverMessage

  const retryAfter = Number(resp.headers.get('retry-after'))
  return Number.isFinite(retryAfter) && retryAfter > 0
    ? i18n.global.t('mh.api.rateLimitedRetryAfter', { sec: retryAfter })
    : i18n.global.t('mh.api.rateLimited')
}

/**
 * Only a REJECTION ends the session. `failed` is the server saying no: the
 * refresh endpoint answers a missing, expired or invalid refresh cookie with
 * a 401. `throttled` (a 429) and `unknown` (a network error, a request the
 * browser cancelled because the page is navigating away, a 5xx) say nothing
 * about whether the session is still valid, so they keep it. The next request
 * that needs the session asks again, and a dead one is rejected then.
 *
 * #1788: the network error and the cancelled request both used to count as
 * `failed`. A refresh cut short by a navigation cleared the signed-in hint,
 * and the next page showed a still-valid session the landing page.
 */
export type RefreshOutcome = 'ok' | 'failed' | 'throttled' | 'unknown'

interface RefreshResult {
  outcome: RefreshOutcome
  principalId: string | null
}

let refreshPromise: Promise<RefreshResult> | null = null

async function tryRefreshToken(): Promise<RefreshResult> {
  // Deduplicate concurrent refresh attempts
  if (refreshPromise) return refreshPromise
  refreshPromise = doRefresh()
  const result = await refreshPromise
  refreshPromise = null
  return result
}

function extractPrincipalFromRefreshBody(data: unknown): string | null {
  if (!data || typeof data !== 'object') return null
  const rec = data as Record<string, unknown>
  if (typeof rec.principal_id === 'string' && rec.principal_id.trim()) return rec.principal_id.trim()
  if (typeof rec.user_id === 'string' && rec.user_id.trim()) return rec.user_id.trim()
  if (rec.user && typeof rec.user === 'object') {
    const u = rec.user as Record<string, unknown>
    if (typeof u.id === 'string' && u.id.trim()) return u.id.trim()
  }
  return null
}

async function doRefresh(): Promise<RefreshResult> {
  // No token to send and none to keep: the refresh credential is an HttpOnly
  // cookie scoped to this exact endpoint, so the browser attaches it and the
  // response replaces it. An empty body is the whole request.
  try {
    const resp = await fetch(`${BASE_URL}/auth/refresh`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '{}',
    })
    // The new access token arrives as a Set-Cookie; read optional principal metadata
    // strictly for cross-account retry fencing.
    if (resp.ok) {
      let principalId: string | null = null
      if (typeof resp.json === 'function') {
        const body = await resp.json().catch(() => null)
        principalId = extractPrincipalFromRefreshBody(body)
      }
      return { outcome: 'ok', principalId }
    }
    if (resp.status === 401 || resp.status === 403) return { outcome: 'failed', principalId: null }
    if (resp.status === 429) return { outcome: 'throttled', principalId: null }
    return { outcome: 'unknown', principalId: null }
  } catch {
    // A network error, or the fetch the browser aborts when the page unloads.
    return { outcome: 'unknown', principalId: null }
  }
}

/**
 * `retried`: this call is the one retry after a refresh attempt.
 * `requireLogoutSession`: require server-verified session revocation on `/auth/logout`;
 * cleared only after `/auth/refresh` has already answered 401/403 so stale cookies
 * can still be expired without masking a live refresh session when localStorage is
 * empty or disabled.
 */
async function request<T>(
  path: string,
  options: RequestOptions & { verifyPlatform?: true } = {},
  retried = false,
  requireLogoutSession = true,
  view = currentPlatformView(),
): Promise<T> {
  const { method = 'GET', body, headers = {}, signal } = options

  // No Authorization header. `BASE_URL` is `/api`, so every call here is
  // same-origin and the browser attaches the `access_token` cookie itself —
  // which the server has always accepted. Reading a token in JS to put it back
  // on the request bought nothing except a credential sitting in localStorage
  // for an XSS to find.
  const fetchHeaders: Record<string, string> = {
    ...headers,
  }
  for (const name of Object.keys(fetchHeaders)) {
    if (name.toLowerCase() === VIEW_HEADER.toLowerCase()) delete fetchHeaders[name]
  }
  const expectedPrincipal =
    (typeof options.expectedPrincipalId === 'string' && options.expectedPrincipalId.trim()) ||
    findHeaderIgnoreCase(fetchHeaders, EXPECTED_PRINCIPAL_HEADER)
  if (expectedPrincipal && !findHeaderIgnoreCase(fetchHeaders, EXPECTED_PRINCIPAL_HEADER)) {
    fetchHeaders[EXPECTED_PRINCIPAL_HEADER] = expectedPrincipal
  }
  const expectedAccountEpoch = options.expectedAccountEpoch
  const startAuthEpoch = clientAuthEpoch
  const isPrincipalOrEpochFenceBroken = (refreshedPrincipalId?: string | null): boolean => {
    if (signal?.aborted) return true
    if (expectedAccountEpoch !== undefined && clientAuthEpoch !== expectedAccountEpoch) {
      return true
    }
    if (expectedPrincipal) {
      if (clientAuthEpoch !== startAuthEpoch) return true
      if (refreshedPrincipalId && refreshedPrincipalId !== expectedPrincipal) return true
      if (clientPrincipalResolver) {
        const livePrincipal = clientPrincipalResolver()
        if (livePrincipal && livePrincipal !== expectedPrincipal) return true
      }
    }
    return false
  }
  if (isPrincipalOrEpochFenceBroken()) throw abortError()
  const platform = (view || options.verifyPlatform) && isManagementRequest(path) &&
    !Object.keys(fetchHeaders).some(name => name.toLowerCase() === 'authorization')
  const managedDevices = /^\/platform\/(?:managed-devices(?:\/|$)|invite-cleanup-retry$)/.test(path)
  if (managedDevices && !platform) throw abortError()
  if (platform) {
    if (view !== currentPlatformView()) throw abortError()
    fetchHeaders[VIEW_HEADER] = 'platform'
  }
  if (path === '/auth/logout' && requireLogoutSession) {
    fetchHeaders['X-Require-Session'] = '1'
  }

  if (body && !(body instanceof FormData)) {
    fetchHeaders['Content-Type'] = 'application/json'
  }

  const oneTimeCode = method === 'POST' &&
    (path === '/platform/access' || /^\/tenant\/[^/]+\/grants\/pair$/.test(path))
  const fetchInit: RequestInit = {
    method,
    headers: fetchHeaders,
    body: body instanceof FormData ? body : body ? JSON.stringify(body) : undefined,
    ...(signal ? { signal } : {}),
    // A redirect must never forward the view header or one-time code.
    ...(platform || oneTimeCode ? { mode: 'same-origin', redirect: 'error' } : {}),
    ...(managedDevices ? { cache: 'no-store' } : {}),
  }
  const resp = await fetch(`${BASE_URL}${path}`, fetchInit)
  if ((managedDevices && signal?.aborted) || (platform && view !== currentPlatformView())) throw abortError()

  if (!resp.ok) {
    const data = oneTimeCode || managedDevices ? {} : await resp.json().catch(() => ({}))
    if (platform && path !== '/platform/access' && [403, 404].includes(resp.status)) {
      window.dispatchEvent(new Event('mh:platform-recheck'))
    }

    if (resp.status === 429) {
      // Being throttled says nothing about the session, so never treat it
      // as an auth failure — the 401 branch below would log the user out
      // and bounce them to a login page that is itself throttled.
      const { showError } = useSnackbar()
      showError(rateLimitMessage(resp, data))
      throw new ApiError(resp.status, data)
    }

    if (
      resp.status === 401 &&
      !AUTH_PATHS.some((p) => path.startsWith(p))
    ) {
      if (retried) {
        // The session was refreshed a moment ago and this request is STILL
        // refused: the credential really is dead.
        endSessionLocally()
      } else {
        const { outcome, principalId: refreshedPrincipalId } = await tryRefreshToken()
        if (managedDevices && (signal?.aborted || view !== currentPlatformView())) throw abortError()
        // Board C P1 #1: NEVER retry a principal/epoch-fenced request (such as
        // clipboard submission carrying `X-Expected-Principal-Id`) if the session
        // principal or auth epoch changed while refreshing the token!
        if (isPrincipalOrEpochFenceBroken(refreshedPrincipalId)) {
          throw abortError()
        }
        // Retry through this same function. Nothing to re-attach: the refresh
        // response replaced the session cookie, so the retry carries the new
        // one. And the retry's own failure is handled as what it is (a 429
        // as a 429, a 403 as a 403), not as a failed session. #1788: a retry
        // throttled right after a SUCCESSFUL refresh used to log the user out.
        if (outcome === 'ok') {
          // Managed-device writes require an explicit choice in this session.
          if (managedDevices && method === 'POST') throw new ApiError(resp.status, data)
          return request<T>(path, options, true, true, view)
        }
        if (outcome === 'failed') {
          endSessionLocally()
          if (path === '/auth/logout') return request<T>(path, options, true, false)
        } else {
          // Keep the session: we never learned whether it was still valid.
          const { showError } = useSnackbar()
          showError(
            outcome === 'throttled'
              ? i18n.global.t('mh.api.rateLimited')
              : i18n.global.t('mh.api.unreachable'),
          )
        }
      }
    }

    // ── 403 ────────────────────────────────────────────────────────────
    //
    // A 403 NEVER ends the session, on any method. It is an authorization
    // verdict on a credential the server just accepted — the opposite of a
    // 401 — and treating the two alike is what turned "you may not read this
    // one thing" into "you are logged out".
    //
    // FR-82, field 2026-09-08: the Devices page mounts a card that fetches
    // `/tenant/{id}/ephemeral-key-settings`, which needs MANAGE_TENANT. Every
    // non-OWNER in the org — including its admins, since DEFAULT_ADMIN
    // deliberately excludes that bit — was logged out by opening the page.
    // The store had a `catch` that carefully left the switch `null`; it never
    // ran on the branch that mattered, because the logout fired one layer
    // below it, before the throw. Three fail-closed nav predicates in
    // `utils/permissions.ts` exist only to route around this rule, and each
    // was written after the same bug in a different corner (analytics,
    // invites, now enrollment keys). The rule was the defect.
    //
    // The only 403 with a navigation is the one that says you are not in this
    // tenant at all, and the SERVER says which it is (`ApiError::NotAMember`
    // ⇒ `error: "not_a_member"`) rather than the client guessing from a
    // message string — `chat`'s "Not a member of this room" is a 403 with the
    // same shape and must not evict anyone from their org.
    //
    // ⚠️ Default direction matters more than either branch: an UNCLASSIFIED
    // 403 does nothing but throw. That is what makes a newly-added
    // permission-gated route inert here by construction, instead of
    // dangerous until someone remembers to add a predicate for it.
    if (resp.status === 403 && !AUTH_PATHS.some((p) => path.startsWith(p))) {
      if ((data as Record<string, string> | null)?.error === 'not_a_member') {
        leaveTenant()
      }
    }

    if (resp.status >= 500) {
      const msg =
        (data as Record<string, string>)?.error ||
        (data as Record<string, string>)?.message ||
        i18n.global.t('mh.api.serverError', { status: resp.status })
      const { showError } = useSnackbar()
      showError(msg)
    }

    throw new ApiError(resp.status, data)
  }

  const contentType = resp.headers.get('content-type') || ''
  if (contentType.includes('application/json')) {
    return raceWithSignal(resp.json() as Promise<T>, signal)
  }
  return raceWithSignal(resp.blob() as unknown as Promise<T>, signal)
}

export const api = {
  // Confirm that the browser accepted the cookie on this one read. All other
  // requests and WS handshakes stay personal until the same account is verified.
  platformProfile: <T>() => request<T>('/auth/me', { verifyPlatform: true }),
  get: <T>(
    path: string,
    options?: Pick<RequestOptions, 'headers' | 'signal' | 'expectedPrincipalId' | 'expectedAccountEpoch'>,
  ) => (options ? request<T>(path, options) : request<T>(path)),
  post: <T>(
    path: string,
    body?: unknown,
    options?: Pick<RequestOptions, 'signal' | 'headers' | 'expectedPrincipalId' | 'expectedAccountEpoch'>,
  ) =>
    request<T>(path, {
      method: 'POST',
      body,
      signal: options?.signal,
      headers: options?.headers,
      expectedPrincipalId: options?.expectedPrincipalId,
      expectedAccountEpoch: options?.expectedAccountEpoch,
    }),
  put: <T>(path: string, body?: unknown) => request<T>(path, { method: 'PUT', body }),
  patch: <T>(path: string, body?: unknown) => request<T>(path, { method: 'PATCH', body }),
  delete: <T>(path: string) => request<T>(path, { method: 'DELETE' }),
  upload: <T>(path: string, formData: FormData) =>
    request<T>(path, { method: 'POST', body: formData }),
}

export { ApiError }
