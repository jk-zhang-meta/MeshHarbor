// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
/**
 * MeshHarbor 8.0.0 Static-Assets-Only PWA Service Worker.
 *
 * SECURITY INVARIANT (PRD §M10 / Codex P0):
 * - Caches ONLY immutable static frontend assets (JS/CSS/fonts/icons/manifest).
 * - STRICTLY NEVER caches `/api/*`, `/ws`, VPN subscriptions, clipboard history,
 *   Quick Drop transfers, auth endpoints, or terminal/SSH streams.
 * - Preserves Web Push notification click handling within `registration.scope`.
 */
const STATIC_CACHE_NAME = 'meshharbor-static-8.0.0'

const STATIC_ASSET_RE =
  /(?:\/assets\/[^/?#]+\.(?:js|css|woff2?|png|svg|ico|webp)|\/(?:favicon\.(?:svg|ico)|apple-touch-icon\.png|icon-(?:maskable-)?(?:192|512)\.png|meshharbor\.svg|logo\.svg|(?:manifest|meshharbor)\.webmanifest))(?:\?[^#]*)?$/i

const FORBIDDEN_CACHE_RE =
  /(?:^|\/)(?:api\/|ws(?:$|\/|\?)|auth\/|oauth\/|clipboard|quick-drop|subscriptions?|ssh|terminal)/i

function isCacheableStaticRequest(request) {
  if (!request || request.method !== 'GET') return false
  const scopeUrl = new URL(self.registration.scope)
  let reqUrl
  try {
    reqUrl = new URL(request.url)
  } catch {
    return false
  }
  if (reqUrl.origin !== scopeUrl.origin) return false
  if (FORBIDDEN_CACHE_RE.test(reqUrl.pathname) || FORBIDDEN_CACHE_RE.test(reqUrl.search)) {
    return false
  }
  return STATIC_ASSET_RE.test(reqUrl.pathname + reqUrl.search)
}

self.addEventListener('install', (event) => {
  event.waitUntil(self.skipWaiting())
})

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches
      .keys()
      .then((keys) =>
        Promise.all(
          keys
            .filter((k) => k.startsWith('meshharbor-static-') && k !== STATIC_CACHE_NAME)
            .map((k) => caches.delete(k)),
        ),
      )
      .then(() => self.clients.claim()),
  )
})

self.addEventListener('fetch', (event) => {
  const req = event.request
  if (!isCacheableStaticRequest(req)) {
    // Bypass Service Worker cache completely for all API, auth, subscription,
    // clipboard, Quick Drop, WebSocket, and dynamic HTML routes.
    return
  }
  event.respondWith(
    caches.open(STATIC_CACHE_NAME).then(async (cache) => {
      const cached = await cache.match(req)
      if (cached) return cached
      const resp = await fetch(req)
      if (
        resp &&
        resp.ok &&
        resp.type === 'basic' &&
        !/no-store|private/i.test(resp.headers.get('cache-control') || '')
      ) {
        cache.put(req, resp.clone()).catch(() => {})
      }
      return resp
    }),
  )
})

function notificationUrl(value) {
  const scope = new URL(self.registration.scope)
  try {
    const target = new URL(value || './', scope)
    if (target.origin !== scope.origin) return scope.href
    if (!target.pathname.startsWith(scope.pathname)) {
      target.pathname = scope.pathname.replace(/\/$/, '') + target.pathname
    }
    return target.href
  } catch {
    return scope.href
  }
}

self.addEventListener('push', (event) => {
  if (!event.data) return

  let data
  try {
    data = event.data.json()
  } catch {
    data = { title: 'MeshHarbor · 织港', body: event.data.text() }
  }

  const options = {
    body: data.body || '',
    icon: new URL('meshharbor.svg', self.registration.scope).href,
    badge: new URL('meshharbor.svg', self.registration.scope).href,
    data: { url: notificationUrl(data.url) },
  }

  event.waitUntil(self.registration.showNotification(data.title || 'MeshHarbor · 织港', options))
})

self.addEventListener('notificationclick', (event) => {
  event.notification.close()
  const url = notificationUrl(event.notification.data?.url)
  event.waitUntil(
    clients.matchAll({ type: 'window', includeUncontrolled: true }).then((clientList) => {
      for (const client of clientList) {
        if (client.url.startsWith(self.registration.scope) && 'focus' in client) {
          client.navigate(url)
          return client.focus()
        }
      }
      return clients.openWindow(url)
    }),
  )
})
