// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
/**
 * FR-131 P2, a port of roomler-ai's FR-135 R1 — a decoder that fails after its
 * first frame recovers in place.
 *
 * Before R1 the composable answered that failure by stopping the worker. On a
 * data-channel session nothing else carries pixels, so the picture froze until
 * the media watchdog re-created the session: 9.4 s and 10.2 s from the error to
 * the next session, measured in upstream FR-132 §8. The bound is 500 ms to the
 * next paint (upstream FR-135 §3.5, §6.8; here FR-131 AC2).
 *
 * The worker now builds a new decoder, asks for a key frame, and the
 * leading-delta gate drops deltas until it lands. It builds a new one because
 * WebCodecs closes a `VideoDecoder` when it errors: `reset()` on it throws
 * `InvalidStateError`, so a reset is not available on the path that matters.
 *
 * This module holds only the decision, so the rules can be tested without
 * WebCodecs:
 *
 * ```
 * decoding ──failure──▶ recovering ──output──▶ decoding
 *                        │    ▲
 *                        └────┘ another failure, within the budget
 * ```
 *
 * ⚠️ Three failures are not this module's to answer, and `onFailure` returns
 * false for them so the worker reports the error as before:
 * - Before the first frame. There it means the browser's probe was wrong for
 *   this stream, and the composable bans the transport and renegotiates. A new
 *   decoder would hide that and leave a black page.
 * - With the per-browser kill switch set (`meshharbor-rc-decode-recover=0`).
 * - Past the budget. A stream this decoder cannot take fails again on every key
 *   frame, so the session goes back to the watchdog's path, which re-creates it.
 */

/** Rebuilds allowed inside `DECODE_RECOVER_WINDOW_MS`. The agent answers at most
 *  two key-frame asks a second, so a stream that kills every decoder uses these
 *  up in a second or two. A fault that recurs more slowly than this keeps
 *  recovering, at a short freeze each time instead of a new session. */
export const DECODE_RECOVER_MAX_ATTEMPTS = 3
export const DECODE_RECOVER_WINDOW_MS = 10_000

export interface DecodeRecovered {
  /** From the failure that began this outage to the first frame after it. */
  ms: number
  /** Decoders built during this outage: more than one means a new decoder
   *  failed before it produced a frame. */
  attempts: number
}

/** A decode worker's recovery state for its session. */
export interface DecodeRecovery {
  /** The session's flag from the main thread. Sticky: a message that omits it
   *  (the idempotent visible-canvas re-init) leaves it as it was. Off until the
   *  main thread says otherwise, like the worker's other session flags. */
  setEnabled(on: boolean): void
  /** The session's video channel is unordered (`meshharbor-rc-unordered-video=1`).
   *  Sticky, like the flag above. */
  setUnorderedChannel(on: boolean): void
  /** A chunk gap. True: the deltas behind it wait at the gate for a key frame.
   *  False: they decode with artefacts, as before R1, and the picture moves.
   *  That is the switch's old path, and the unordered channel's only path: a
   *  lost packet there kills its chunk, which is routine, and at 1 % loss a key
   *  frame rarely survives whole (upstream FR-135 §6.8). A gate waiting for one holds the
   *  picture still until the watchdog re-creates the session. */
  gapClosesGate(): boolean
  /** The decoder failed. True: build a new decoder, ask for a key frame, and do
   *  not report the error as fatal. False: report it as before. */
  onFailure(framesDecoded: number, nowMs: number): boolean
  /** A frame came out of the decoder. Returns the outage it ended, once. */
  onOutput(nowMs: number): DecodeRecovered | null
  /** Decoders built during the outage in progress; 0 when there is none. */
  readonly attempts: number
}

export function createDecodeRecovery(): DecodeRecovery {
  let enabled = false
  let unorderedChannel = false
  // Every rebuild still inside the window, oldest first.
  let rebuilds: number[] = []
  let outageSince: number | null = null
  let attempts = 0
  return {
    setEnabled(on: boolean): void {
      enabled = on
    },
    setUnorderedChannel(on: boolean): void {
      unorderedChannel = on
    },
    gapClosesGate(): boolean {
      return enabled && !unorderedChannel
    },
    onFailure(framesDecoded: number, nowMs: number): boolean {
      if (!enabled || framesDecoded === 0) return false
      rebuilds = rebuilds.filter((t) => nowMs - t < DECODE_RECOVER_WINDOW_MS)
      if (rebuilds.length >= DECODE_RECOVER_MAX_ATTEMPTS) return false
      rebuilds.push(nowMs)
      if (outageSince === null) outageSince = nowMs
      attempts++
      return true
    },
    onOutput(nowMs: number): DecodeRecovered | null {
      if (outageSince === null) return null
      const recovered = { ms: nowMs - outageSince, attempts }
      outageSince = null
      attempts = 0
      return recovered
    },
    get attempts() {
      return attempts
    },
  }
}

// ── Wave 2 — Tiered Recovery Ladder & Make-Before-Break Standby Handover ─────

export type RecoveryTier = 'keyframe' | 'decoder-reset' | 'standby-handover'
export type RecoveryLadderAction = RecoveryTier | 'reconnect' | 'none'

export interface RecoveryLadderConfig {
  keyframeAfterMs?: number
  decoderResetAfterMs?: number
  standbyHandoverAfterMs?: number
  reconnectAfterMs?: number
}

export interface RecoveryLadderInput {
  nowMs: number
  mediaAdvanced: boolean
  transportAlive: boolean
  /** True when the host intentionally pauses at 0 fps (stationary desktop):
   *  suppresses spurious Tier 1..4 recovery and clears stall escalation. */
  stationary: boolean
  hasCustomDecoder: boolean
  standbySupported?: boolean
}

export interface RecoveryLadder {
  evaluate(input: RecoveryLadderInput): RecoveryLadderAction
  reset(): void
  readonly currentTier: number
  readonly stalledSinceMs: number | null
  stalledMs(nowMs: number): number
}

export const DEFAULT_RECOVERY_LADDER_CONFIG: Required<RecoveryLadderConfig> = {
  keyframeAfterMs: 2500,
  decoderResetAfterMs: 5000,
  standbyHandoverAfterMs: 8000,
  reconnectAfterMs: 18_000,
}

/**
 * Tiered stall-recovery progression:
 *   Tier 1: keyframe request (`PLI` / `rc:keyframe`)
 *   Tier 2: custom decoder reset (`reset-decoder`)
 *   Tier 3: make-before-break standby peer handover
 *   Fallback: full session reconnect if standby cannot land
 *
 * In-session ICE reoffers are intentionally omitted because the hub rejects
 * active-session SDP offers with `bad_phase`.
 *
 * Stationary 0 fps desktops (`stationary: true`) suppress all recovery tiers.
 */
export function createRecoveryLadder(config?: RecoveryLadderConfig): RecoveryLadder {
  const cfg: Required<RecoveryLadderConfig> = {
    keyframeAfterMs: config?.keyframeAfterMs ?? DEFAULT_RECOVERY_LADDER_CONFIG.keyframeAfterMs,
    decoderResetAfterMs: config?.decoderResetAfterMs ?? DEFAULT_RECOVERY_LADDER_CONFIG.decoderResetAfterMs,
    standbyHandoverAfterMs: config?.standbyHandoverAfterMs ?? DEFAULT_RECOVERY_LADDER_CONFIG.standbyHandoverAfterMs,
    reconnectAfterMs: config?.reconnectAfterMs ?? DEFAULT_RECOVERY_LADDER_CONFIG.reconnectAfterMs,
  }
  let stallSinceMs: number | null = null
  let lastFiredTier = 0

  return {
    evaluate(input: RecoveryLadderInput): RecoveryLadderAction {
      if (input.mediaAdvanced || input.stationary) {
        stallSinceMs = null
        lastFiredTier = 0
        return 'none'
      }
      if (stallSinceMs === null) {
        stallSinceMs = input.nowMs
      }
      const elapsed = Math.max(0, input.nowMs - stallSinceMs)
      if (lastFiredTier < 1 && elapsed >= cfg.keyframeAfterMs) {
        lastFiredTier = 1
        return 'keyframe'
      }
      if (lastFiredTier < 2 && elapsed >= cfg.decoderResetAfterMs) {
        lastFiredTier = 2
        if (input.hasCustomDecoder) return 'decoder-reset'
      }
      if (lastFiredTier < 3 && elapsed >= cfg.standbyHandoverAfterMs) {
        lastFiredTier = 3
        if (input.standbySupported !== false) return 'standby-handover'
      }
      if (lastFiredTier < 4 && elapsed >= cfg.reconnectAfterMs) {
        lastFiredTier = 4
        return 'reconnect'
      }
      return 'none'
    },
    reset(): void {
      stallSinceMs = null
      lastFiredTier = 0
    },
    get currentTier(): number {
      return lastFiredTier
    },
    get stalledSinceMs(): number | null {
      return stallSinceMs
    },
    stalledMs(nowMs: number): number {
      return stallSinceMs === null ? 0 : Math.max(0, nowMs - stallSinceMs)
    },
  }
}

export interface StandbyPeerSlot {
  gen: number
  sessionId: string | null
  iceConnected: boolean
  firstFrameRendered: boolean
}

export interface StandbySwapResult {
  previousGen: number
  previousSessionId: string | null
  activeGen: number
  activeSessionId: string | null
}

export interface StandbyHandoverState {
  setPrimary(sessionId: string | null): number
  bindPrimarySession(gen: number, sessionId: string): void
  beginStandby(sessionId?: string | null): number
  bindStandbySession(gen: number, sessionId: string): void
  markStandbyIceConnected(gen: number): boolean
  markStandbyFirstFrame(gen: number): boolean
  canCommitStandby(gen?: number): boolean
  commitStandby(): StandbySwapResult | null
  abortStandby(gen?: number): void
  acceptsGeneration(gen: number): boolean
  isStandbyGeneration(gen: number): boolean
  reset(): void
  readonly activeGen: number
  readonly primarySessionId: string | null
  readonly standby: Readonly<StandbyPeerSlot> | null
}

/**
 * Make-before-break standby-peer ownership guard.
 * Keeps `activeGen` painting & owning input until the standby generation has
 * completed BOTH ICE connectivity AND its first decoded frame, then swaps
 * atomically so older-generation late frames/events are rejected cleanly.
 */
export function createStandbyHandoverState(): StandbyHandoverState {
  let genSeq = 0
  let activeGen = 0
  let primarySessionId: string | null = null
  let standby: StandbyPeerSlot | null = null

  return {
    setPrimary(sessionId: string | null): number {
      genSeq += 1
      activeGen = genSeq
      primarySessionId = sessionId
      standby = null
      return activeGen
    },
    bindPrimarySession(gen: number, sessionId: string): void {
      if (gen === activeGen) primarySessionId = sessionId
    },
    beginStandby(sessionId: string | null = null): number {
      genSeq += 1
      standby = {
        gen: genSeq,
        sessionId,
        iceConnected: false,
        firstFrameRendered: false,
      }
      return genSeq
    },
    bindStandbySession(gen: number, sessionId: string): void {
      if (standby && standby.gen === gen) {
        standby.sessionId = sessionId
      }
    },
    markStandbyIceConnected(gen: number): boolean {
      if (!standby || standby.gen !== gen) return false
      standby.iceConnected = true
      return true
    },
    markStandbyFirstFrame(gen: number): boolean {
      if (!standby || standby.gen !== gen) return false
      standby.firstFrameRendered = true
      return true
    },
    canCommitStandby(gen?: number): boolean {
      if (!standby) return false
      if (gen !== undefined && standby.gen !== gen) return false
      return standby.iceConnected && standby.firstFrameRendered
    },
    commitStandby(): StandbySwapResult | null {
      if (!standby || !standby.iceConnected || !standby.firstFrameRendered) return null
      const previousGen = activeGen
      const previousSessionId = primarySessionId
      activeGen = standby.gen
      primarySessionId = standby.sessionId
      standby = null
      return {
        previousGen,
        previousSessionId,
        activeGen,
        activeSessionId: primarySessionId,
      }
    },
    abortStandby(gen?: number): void {
      if (!standby) return
      if (gen !== undefined && standby.gen !== gen) return
      standby = null
    },
    acceptsGeneration(gen: number): boolean {
      return activeGen > 0 && gen === activeGen
    },
    isStandbyGeneration(gen: number): boolean {
      return standby !== null && standby.gen === gen
    },
    reset(): void {
      activeGen = 0
      primarySessionId = null
      standby = null
    },
    get activeGen(): number {
      return activeGen
    },
    get primarySessionId(): string | null {
      return primarySessionId
    },
    get standby(): Readonly<StandbyPeerSlot> | null {
      return standby ? { ...standby } : null
    },
  }
}
