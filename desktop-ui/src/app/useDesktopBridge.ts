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
  evaluateNativeViewerRcEvent,
  getAccountEpoch,
  queryKeys,
  reconcileAuthChangedPayload,
  type NativeViewerRcStateEvent,
  type WindowIntentDelivery,
} from '@/platform'
import { useI18n } from '@/lib/i18n'
import { useToast } from '@/design-system'
import { useDesktopRouter } from './RouterContext'

function formatRcErrorMessage(
  ev: NativeViewerRcStateEvent,
  targetLabel: string | null,
  tr: (zh: string, en: string) => string,
): string {
  const code = String(ev.code ?? '').trim().toLowerCase()
  const prefix = targetLabel ? `${targetLabel}：` : ''
  const enPrefix = targetLabel ? `${targetLabel}: ` : ''

  // Check specific timeout codes BEFORE generic consent/denied substrings (P2-03).
  if (code === 'consent_timeout' || code.includes('timeout')) {
    return tr(`${prefix}远程连接超时，请重试`, `${enPrefix}Remote connection timed out`)
  }
  if (
    code === 'consent_denied' ||
    code === 'consent_rejected' ||
    code.includes('denied') ||
    code.includes('rejected')
  ) {
    return tr(`${prefix}对方已拒绝远程控制请求`, `${enPrefix}Remote access request was declined`)
  }
  if (code.includes('offline') || code.includes('unreachable')) {
    return tr(`${prefix}目标设备当前离线或不可达`, `${enPrefix}Target device is offline or unreachable`)
  }
  if (code.includes('auth') || code.includes('forbidden') || code.includes('unauthorized')) {
    return tr(`${prefix}远程连接鉴权失败，请重新登录后重试`, `${enPrefix}Remote session authorization failed`)
  }

  const raw = String(ev.message ?? '').trim()
  const sanitized = raw
    .replace(/\b(?:v1|v2)\b/gi, '')
    .replace(/\s{2,}/g, ' ')
    .trim()
  if (sanitized && sanitized.length <= 140) {
    return tr(`${prefix}远程连接中断（${sanitized}）`, `${enPrefix}Remote session failed (${sanitized})`)
  }
  return tr(`${prefix}远程桌面连接异常中断`, `${enPrefix}Remote desktop session interrupted`)
}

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

    const handleRcStateEvent = (rawPayload: unknown, ep: number) => {
      if (!rawPayload || typeof rawPayload !== 'object') {
        void queryClient.invalidateQueries({ queryKey: queryKeys.daemon.pendingConsents(ep) })
        return
      }

      const ev = rawPayload as NativeViewerRcStateEvent
      const kind = typeof ev.event === 'string' ? ev.event.trim().toLowerCase() : ''

      // Never trigger query refetch churn on 1 Hz native viewer stats telemetry.
      if (kind === 'stats') {
        return
      }

      void queryClient.invalidateQueries({ queryKey: queryKeys.daemon.pendingConsents(ep) })

      if (kind !== 'state' && kind !== 'error') {
        return
      }

      const sessionKey = typeof ev.session_key === 'string' ? ev.session_key.trim() : ''
      const launchGen =
        typeof ev.launch_gen === 'number' && Number.isFinite(ev.launch_gen)
          ? Math.trunc(ev.launch_gen)
          : 0

      if (kind === 'error') {
        const eventKey = `error:${String(ev.code ?? '')}:${String(ev.message ?? '')}`
        const verdict = evaluateNativeViewerRcEvent(sessionKey, launchGen, eventKey, false)
        if (!verdict.accept) return
        handlersRef.current.toast.error(
          formatRcErrorMessage(ev, verdict.agentName, handlersRef.current.tr),
        )
        return
      }

      const state = typeof ev.state === 'string' ? ev.state.trim().toLowerCase() : ''
      if (!state) return

      const verdict = evaluateNativeViewerRcEvent(
        sessionKey,
        launchGen,
        `state:${state}`,
        state === 'closed',
      )
      if (!verdict.accept) return

      const labelZh = verdict.agentName || '目标设备'
      const labelEn = verdict.agentName || 'remote device'

      switch (state) {
        case 'consent_pending':
          handlersRef.current.toast.info(
            handlersRef.current.tr(
              `正在等待 ${labelZh} 确认远程连接…`,
              `Waiting for ${labelEn} to approve remote access…`,
            ),
          )
          break
        case 'connected':
          handlersRef.current.toast.success(
            handlersRef.current.tr(
              `已连接到 ${labelZh}`,
              `Connected to ${labelEn}`,
            ),
          )
          break
        case 'reconnecting':
          handlersRef.current.toast.info(
            handlersRef.current.tr(
              `正在重新连接 ${labelZh}…`,
              `Reconnecting to ${labelEn}…`,
            ),
          )
          break
        case 'closed':
        default:
          break
      }
    }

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
          handleRcStateEvent(payload, ep)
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
