// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
/**
 * Tauri v2 Lifecycle & EventHub bridge for MeshHarbor 9.0.0 Desktop UI.
 *
 * Ordering guarantees (per Codex read-only review):
 * 1. Subscribe to ALL EventHub topics FIRST (buffering any early `window-intent`
 *    deliveries until `cmd_window_ready` completes so no intent is ever dropped).
 * 2. Call `resyncEventHub()` and reconcile any recent buffered events.
 * 3. Allocate `docGen` (persisted centrally for all lifecycle leases) and call
 *    `reportReady(docGen)`, then flush deduplicated intents by `state_revision`.
 * 4. Deduplicate `auth-changed` via `reconcileAuthChangedPayload` so same-account
 *    progress broadcasts never spuriously bump `accountEpoch`.
 */
import { useEffect, useRef } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import {
  desktopApi,
  getAccountEpoch,
  queryKeys,
  reconcileAuthChangedPayload,
  type WindowIntentDelivery,
} from '@/platform'
import { useI18n } from '@/lib/i18n'
import { useToast } from '@/design-system'
import { useDesktopRouter } from './RouterContext'

export function useDesktopBridge(): void {
  const queryClient = useQueryClient()
  const { navigatePath, navigate } = useDesktopRouter()
  const { tr } = useI18n()
  const toast = useToast()

  const handlersRef = useRef({ navigatePath, navigate, tr, toast })
  handlersRef.current = { navigatePath, navigate, tr, toast }

  useEffect(() => {
    let active = true
    let readyComplete = false
    let highestIntentRevision = -1
    const bufferedIntents: WindowIntentDelivery[] = []
    const unsubs: Array<() => void> = []

    const handleIntent = (delivery: WindowIntentDelivery | null | undefined) => {
      if (!active || !delivery) return
      if (
        typeof delivery.state_revision === 'number' &&
        delivery.state_revision >= 0 &&
        delivery.state_revision <= highestIntentRevision
      ) {
        return
      }
      if (typeof delivery.state_revision === 'number' && delivery.state_revision >= 0) {
        highestIntentRevision = delivery.state_revision
      }
      if (delivery.route) {
        handlersRef.current.navigatePath(delivery.route)
      }
      if (Array.isArray(delivery.actions)) {
        for (const action of delivery.actions) {
          if (!action || typeof action !== 'object') continue
          const kind = String(action.kind ?? '')
          if (kind === 'ConsentFallback' || kind === 'consent_fallback') {
            handlersRef.current.navigate('overview')
            void queryClient.invalidateQueries({
              queryKey: queryKeys.daemon.pendingConsents(getAccountEpoch()),
            })
            handlersRef.current.toast.info(
              handlersRef.current.tr(
                '收到新的远程桌面连接请求，请在概览页确认。',
                'Incoming remote desktop request — confirm it in Overview.',
              ),
            )
          } else if (kind === 'ProfileRequiresSignin' || kind === 'profile_requires_signin') {
            handlersRef.current.navigate('account')
            handlersRef.current.toast.info(
              handlersRef.current.tr(
                '请先完成账号登录以恢复同步。',
                'Sign in to your MeshHarbor account to resume sync.',
              ),
            )
          } else if (kind === 'UpdateCheckResult' || kind === 'update_check_result') {
            void queryClient.invalidateQueries({
              queryKey: queryKeys.daemon.updateStatus(getAccountEpoch()),
            })
          }
        }
      }
    }

    const handleTopicEvent = (topic: string, payload: unknown) => {
      if (!active) return
      const ep = getAccountEpoch()
      switch (topic) {
        case 'window-intent': {
          const delivery = payload as WindowIntentDelivery | null | undefined
          if (!delivery) return
          if (!readyComplete) {
            bufferedIntents.push(delivery)
          } else {
            handleIntent(delivery)
          }
          break
        }
        case 'daemon-events':
          void queryClient.invalidateQueries({ queryKey: queryKeys.daemon.status(ep) })
          void queryClient.invalidateQueries({ queryKey: queryKeys.daemon.deviceView(ep) })
          void queryClient.invalidateQueries({ queryKey: queryKeys.vpn.snapshot(ep) })
          break
        case 'rc-state':
          void queryClient.invalidateQueries({ queryKey: queryKeys.daemon.pendingConsents(ep) })
          break
        case 'quickdrop-progress':
          void queryClient.invalidateQueries({ queryKey: queryKeys.quickDrop.all(ep) })
          break
        case 'clipboard-sync':
          void queryClient.invalidateQueries({ queryKey: queryKeys.clipboard.history(ep) })
          break
        case 'auth-changed': {
          const bumped = reconcileAuthChangedPayload(payload as Record<string, unknown> | null)
          if (!bumped) {
            // Same-account progress update (e.g., awaiting browser login): refresh account/status only.
            const nextEp = getAccountEpoch()
            void queryClient.invalidateQueries({ queryKey: queryKeys.daemon.accountState(nextEp) })
            void queryClient.invalidateQueries({ queryKey: queryKeys.daemon.status(nextEp) })
          }
          break
        }
        default:
          break
      }
    }

    async function bootstrap() {
      const subscribe = async <T,>(
        topic: Parameters<typeof desktopApi.lifecycle.subscribeEvent>[0],
      ) => {
        try {
          const fn = await desktopApi.lifecycle.subscribeEvent<T>(topic, (payload) => {
            handleTopicEvent(topic, payload)
          })
          if (!active) fn()
          else unsubs.push(fn)
        } catch {
          /* ignore */
        }
      }

      // 1. Install listeners FIRST so no post-ready intent is ever lost.
      await Promise.all([
        subscribe<WindowIntentDelivery>('window-intent'),
        subscribe<Record<string, unknown>>('daemon-events'),
        subscribe<Record<string, unknown>>('rc-state'),
        subscribe<Record<string, unknown>>('quickdrop-progress'),
        subscribe<Record<string, unknown>>('clipboard-sync'),
        subscribe<Record<string, unknown>>('auth-changed'),
      ])
      if (!active) return

      // 2. Resync EventHub and reconcile any recent buffered deliveries.
      try {
        const snap = await desktopApi.lifecycle.resyncEventHub()
        if (active && Array.isArray(snap?.recent)) {
          for (const entry of snap.recent) {
            if (entry && typeof entry.topic === 'string') {
              handleTopicEvent(entry.topic, entry.payload)
            }
          }
        }
      } catch {
        /* ignore in mock mode */
      }
      if (!active) return

      // 3. Allocate docGen (stored centrally in ipc.ts for leases) & report window ready.
      try {
        const docGen = await desktopApi.lifecycle.allocateDocGen()
        if (!active) return
        const initialIntent = await desktopApi.lifecycle.reportReady(docGen)
        if (!active) return
        readyComplete = true
        handleIntent(initialIntent)
      } catch {
        readyComplete = true
      }

      // 4. Flush any intents that arrived during handshake (deduplicated by state_revision).
      while (bufferedIntents.length > 0 && active) {
        const next = bufferedIntents.shift()
        if (next) handleIntent(next)
      }
    }

    void bootstrap()

    return () => {
      active = false
      for (const fn of unsubs) {
        try {
          fn()
        } catch {
          /* ignore */
        }
      }
    }
  }, [queryClient])
}
