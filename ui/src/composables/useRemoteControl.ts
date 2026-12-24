// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { appRoutePath } from '@/utils/deployment'
import { defaultStunServers } from '@/utils/stun'
import {
  AdaptiveStripePacer,
  computeSafeChunkSlice,
  createTransferCheckpointStore,
  tryOpenOpfsStreamingSink,
} from '@/utils/rcFileTransferResilience'
import { ref, watch, onBeforeUnmount, computed, type Ref, type ComputedRef } from 'vue'
import { useWsStore } from '@/stores/ws'
import { api } from '@/api/client'
import { currentPlatformView } from '@/api/platformView'
import { copyable, copyDirectory, inCopyDirectory, type CopyEntry } from './managerFile'
import type { Agent } from '@/stores/agents'
import { sdpFingerprint, transportMac, verifyTransportMac } from '@/utils/extauth'
import {
  applyPeerAuthVerdict,
  browserStorage,
  controllerKeyFor,
  generateEphemeralFileChildKeyPair,
  indexedDbKeyBackend,
  judgePeerAuth,
  offerAsk,
  withinMs,
  newPeerAuthNonce,
  peerAuthAskDisabled,
  peerAuthCanVerify,
  peerAuthFingerprint,
  shouldAskPeerAuth,
  signFileChildOfferProof,
  singleFingerprint,
  storagePins,
  trustChangedKey,
  type PeerAuthJudgement,
  type PeerAuthPins,
} from '@/utils/peerAuth'
import { friendlyExtauthRefusal } from './useExternalLogin'
import {
  cellCodecOfTransport,
  cellsFromCaps,
  rememberCellFailure,
  rememberedCellFailures,
  resolveChroma,
} from '@/composables/videoCells'
import {
  bestClockSample,
  clockSample,
  epochNowUs,
  normalizeCtxMode,
  normalizeIntKnob,
  StruggleWindow,
  DEFAULT_MAX_DECODE_QUEUE,
  DEFAULT_STRUGGLE_QUEUE,
  DEFAULT_STRUGGLE_WINDOWS,
  type ClockSample,
  type CtxMode,
  type HopWindow,
} from '@/workers/rc-hop-stats'
import {
  normalizeSharpenMode,
  normalizeSharpness,
  DEFAULT_RCAS_SHARPNESS,
  type SharpenMode,
} from '@/workers/rc-fsr-render'
import {
  createRecoveryLadder,
  createStandbyHandoverState,
} from '@/workers/rc-decode-recovery'
import { StreamingSha256, hashBlobSha256Hex } from '@/utils/sha256'

/**
 * Remote-control session state machine driven from the controller browser.
 *
 * Lifecycle: idle → requesting → awaiting_consent → negotiating → connected
 *                                                                ↘ error
 *                                                                ↘ closed
 *
 * The composable owns one RTCPeerConnection per session. It uses the shared
 * WS connection (useWsStore) as the signalling transport and speaks the
 * `rc:*` protocol. See docs/remote-control.md §7.
 */

export type RcPhase =
  | 'idle'
  | 'requesting'
  | 'awaiting_consent'
  | 'negotiating'
  | 'connected'
  | 'reconnecting'
  | 'closed'
  | 'error'

import {
  beginAttempt,
  describeConnectTiming,
  STALL_SNACK_MIN_GAP_MS,
  formatConnectTiming,
  type RcConnectMark,
  type RcConnectRecorder,
} from './rcConnectTiming'
import { createConnectTimingUploader, type RcConnectOutcome } from './rcConnectTimingUpload'
import { createResumeRecordUploader } from './rcResumeRecord'
import { createHoldPaintGap, createSessionHold, holdWindowFor, type RcHoldPaintGap, type RcHoldSummary } from './rcSessionHold'
import { PAINT_GAP_CLOSED, PAINT_GAP_MARK, PAINT_GAP_MARKED, createPaintGapMark } from '@/workers/rc-paint-gap'
import {
  PROBE_TARGET,
  benchSessionMode,
  benchStats,
  createBenchProber,
  createL4Uploader,
  createVideoBenchSampler,
  formatBenchLine,
  probeTargetPointer,
  storedBenchMode,
  type BenchMode,
  type BenchPath,
  type BenchProber,
  type VideoBenchSampler,
} from './rcBench'
import { useSnackbar } from './useSnackbar'
import { useRemoteRecording, type RecordChannel } from './useRemoteRecording'
import {
  grantHoldsPrivacy,
  openPrivacyChannel,
  usePrivacyMode,
  withPrivacyAsked,
  type PrivacyChannel,
} from './usePrivacyMode'
import { keepBusySetMessage, parseKeepBusyState, type KeepBusyRequest, type KeepBusyState } from './keepBusy'
import { parseDisplayMatchState, type DisplayMatchState } from './displayMatch'
import {
  FRAME_RATE_STORAGE_KEY,
  agentOffersHighRefresh,
  fpsWireMessage,
  frameRateAnswerOf,
  frameRateOptions,
  hostRefreshHzOf,
  toFrameRate,
  type FrameRate,
} from './frameRate'
import {
  createRelAccumulator,
  relativeAutoSwitchedOff,
  relativeButtonMessage,
  shouldAutoEnterRelative,
} from './relativeMouse'
import {
  createPointerPressTracker,
  phoneSized,
  readTouchMode,
  releaseForCancelledPointer,
  stageTouchAction,
  TOUCH_MODE_STORAGE_KEY,
  type TouchMode,
} from './touchInput'
import {
  createDirectGestures,
  createTrackpadGestures,
  createWheelSteps,
  WHEEL_CARRY_IDLE_MS,
  type GestureAction,
  type TouchSample,
  type TrackpadAction,
} from './touchGestures'
import { modsOf, type ControlsSink, type MouseBtn } from './touchControls'
import { parseFeaturesRefused } from './useSessionFeatures'
import { ctrlAltDelFrames } from './ctrlAltDel'
import { asTwoFactorRefusal, twoFactorRefusalText } from '@/utils/twoFactor'
import i18n from '@/plugins/i18n'

/** FR-131 P3 — the words this module's pure helpers return, in the reader's
 *  language (`remote.viewer.*`); English unless they chose Chinese. */
function rcT(key: string, named?: Record<string, unknown>): string {
  return named ? i18n.global.t(key, named) : i18n.global.t(key)
}

/**
 * Backoff ladder for the auto-reconnect path. The first three steps
 * (250 ms / 500 ms / 1 s) are tuned for desktop-transition recovery —
 * a Win+L lock or a M3 SYSTEM-context capture handoff usually
 * resolves in well under a second, and a 2 s first-retry would leave
 * a visible black-frame window every time the user touches the lock
 * screen. The last three (2 s / 4 s / 8 s) cover real network drops.
 * Past them the ladder retries every `RC_RECONNECT_STEADY_MS` and never
 * gives up on its own (rc.23): the operator's Disconnect ends it.
 */
export const RC_RECONNECT_LADDER_MS = [250, 500, 1000, 2000, 4000, 8000] as const

/**
 * Steady-state retry delay used AFTER `RC_RECONNECT_LADDER_MS` is
 * exhausted. rc.23 — the DC stays "open" from the operator's POV by
 * never surfacing a terminal "budget exhausted" state; the reconnect
 * loop keeps trying every `RC_RECONNECT_STEADY_MS` until the operator
 * cancels via the existing Cancel button or the upload completes via
 * resume. Field repro on the field-test host 2026-05-11/12: large file uploads
 * fail with the legacy 6-attempt cap because ESET intercepts cause
 * repeated DC drops; an operator who walks away from their machine
 * came back to a failed upload with no diagnostic context. With the
 * cap removed, they can leave it retrying and inspect the log
 * panel (also new in rc.23) at their leisure.
 */
export const RC_RECONNECT_STEADY_MS = 8000

/**
 * Extra delay for consecutive **dead-air** cycles — sessions that reached
 * `connected` but never delivered a single frame before the media watchdog
 * tore them down.
 *
 * `RC_RECONNECT_LADDER_MS` alone cannot slow this down, because reaching
 * `connected` used to reset the attempt counter: the peer connects, the
 * watchdog kills it 10 s later (`RC_WATCHDOG_TICK_MS` × `RC_STALL_FAIL_TICKS`)
 * having seen no media, and the next retry starts back at 250 ms. The ladder
 * counts CONNECTION failures, and this failure happens after a successful
 * connection — so the backoff never grew and the retry ran at fixed rate
 * forever.
 *
 * Field 2026-08-07: a controller left pointed at winhost-a, whose Check Point
 * profile leaves it with no usable ICE candidate, produced **388 sessions in
 * 24 h** — each connecting, running ~10.9 s of dead air, and dying. The other
 * hosts in the same office logged 3 and 4.
 *
 * The first two cycles stay fast: a lock-screen/SYSTEM-context handoff or a
 * codec renegotiation genuinely can produce one frameless session. From the
 * third, the pair almost certainly has no media path at all, and retrying
 * every ~19 s buys nothing — so back off to minutes and tell the operator.
 */
export const RC_DEAD_AIR_LADDER_MS = [0, 0, 0, 30_000, 60_000, 120_000, 300_000] as const

/**
 * Consecutive dead-air cycles → minimum delay before the next attempt.
 * `streak` is the number of frameless sessions seen in a row (1 = the first).
 * Exported for unit testing.
 */
export function deadAirDelayMs(streak: number): number {
  if (streak <= 0) return 0
  return RC_DEAD_AIR_LADDER_MS[Math.min(streak, RC_DEAD_AIR_LADDER_MS.length - 1)]
}

/**
 * S3 viewer resilience — detection constants. All exported so the
 * decision tables below are unit-lockable.
 *
 * - `RC_PC_DISCONNECTED_GRACE_MS`: how long the peer connection may sit
 *   in `'disconnected'` before we treat it as a failure and re-create
 *   the session. Kept at 8 s (> `webrtc-ice`'s 5 s disconnect timeout) so
 *   cross-Pacific jitter / transient ICE flaps recover cleanly while
 *   `iceConnectionState === 'failed'` still tears down immediately.
 * - `RC_SIGNALING_TIMEOUT_MS`: max time in `'negotiating'` before the
 *   attempt is abandoned and the ladder advances. ICE legitimately
 *   varies by network here (a corp-VPN host reaching a DERP relay is
 *   nothing like a LAN pair), so this stays generous.
 * - `RC_REQUEST_TIMEOUT_MS` (FR-22): the same bound applied to
 *   `'requesting'`, which is a different question - *did the server
 *   answer at all?* That is one hop, measured sub-second across ten
 *   consecutive sessions, so guarding it with the ICE-sized number meant
 *   a lost request cost 15 s before the 250 ms ladder retried and
 *   succeeded on the normal ~3 s path: about 18 s total, which is
 *   exactly the "sometimes 10-15 seconds" the operator reported. The bad
 *   case is now ~7 s; the good case is untouched.
 *   `awaiting_consent` is exempt from both - the SERVER owns that
 *   timeout (consent_timeout), and a human on a Prompt-mode org device
 *   may legitimately take longer than any client-side number.
 * - Watchdog: ticks every `RC_WATCHDOG_TICK_MS` while connected. After
 *   `RC_STALL_PROBE_TICKS` ticks with zero media progress it sends ONE
 *   `rc:keyframe` probe — a static remote desktop legitimately produces
 *   no frames, so flat counters alone must NOT trigger a reconnect; a
 *   live agent answers the probe with an IDR within a tick. Only if the
 *   counters stay flat through `RC_STALL_FAIL_TICKS` (probe unanswered)
 *   is the pipe declared dead.
 */
export const RC_PC_DISCONNECTED_GRACE_MS = 8000
export const RC_SIGNALING_TIMEOUT_MS = 15000
export const RC_REQUEST_TIMEOUT_MS = 4000

/**
 * #1631 - how long a request that went out and was then abandoned (the view
 * unmounted or the operator hung up while it was unanswered) keeps a
 * terminator armed for its late `rc:session.created`
 * (`createAbandonedRequestRegistry`). Twice the request timeout: a create
 * later than that would have been abandoned by the ladder anyway, and the
 * next request to the same agent reaps it on the hub.
 */
export const RC_LATE_CREATE_WINDOW_MS = 2 * RC_REQUEST_TIMEOUT_MS

/**
 * FR-22 - how long an attempt may sit in `phase` before the ladder
 * abandons it. `null` means "do not arm": `awaiting_consent` is
 * human-paced and server-owned, and the terminal phases have nothing
 * left to wait for.
 *
 * Exported and total over `RcPhase` so the table is unit-lockable and a
 * new phase must declare its own bound rather than silently inheriting
 * the ICE-sized one.
 */
export function signalingTimeoutFor(phase: RcPhase): number | null {
  switch (phase) {
    case 'requesting':
      return RC_REQUEST_TIMEOUT_MS
    case 'negotiating':
      return RC_SIGNALING_TIMEOUT_MS
    default:
      return null
  }
}

/**
 * PR-1 pre-flight: how long connect() waits for the signalling socket
 * to reach 'connected' after a re-key redial (or a plain cold socket)
 * before proceeding anyway and letting the ladder pace retries.
 */
export const RC_PREFLIGHT_WS_WAIT_MS = 5000
export const RC_WATCHDOG_TICK_MS = 1000
export const RC_STALL_PROBE_TICKS = 6
export const RC_STALL_FAIL_TICKS = 10
/**
 * rcfix 2026-11-04 — the watchdog judges the TRANSPORT, not frame novelty.
 * A near-static Windows desktop legitimately sends few or no frames, and the
 * old rule (media bytes flat for `RC_STALL_FAIL_TICKS`) hung up healthy
 * sessions every ~11 s and reconnected in a loop (measured: 0 lost, 0 NACK,
 * 0 PLI, RTT 5-10 ms; that churn was the "3 fps"). Now `RC_STALL_FAIL_TICKS`
 * counts ticks in which NOTHING arrived on the selected candidate pair (RTP,
 * RTCP and every data channel, the control channel's answers included; ICE
 * checks are excluded by the spec). Media flat while the transport is alive
 * re-probes with `rc:keyframe` every `RC_STALL_REPROBE_TICKS`, and only after
 * `RC_STALL_MEDIA_FAIL_TICKS` of unanswered probes (a dead pump behind a live
 * peer) is the session re-created. A browser without candidate-pair bytes
 * reads every tick as transport-flat: the pre-rcfix rule, exactly.
 */
export const RC_STALL_REPROBE_TICKS = 10
export const RC_STALL_MEDIA_FAIL_TICKS = 45

/**
 * Sub-`connected` health surfaced while `phase === 'connected'`:
 * the session is still up but something is wrong. Priority order
 * (highest wins): transport_unstable (pc left 'connected'),
 * media_stalled (probe outstanding, no frames), signalling_offline
 * (WS down — media may still flow P2P, but no renegotiation is
 * possible).
 */
export type RcDegradedReason =
  | 'transport_unstable'
  | 'media_stalled'
  | 'signalling_offline'

/**
 * `rc:terminate` reasons that auto-re-create the session instead of
 * closing the viewer. `agent_disconnect` is the reported VPN/agent-WS
 * displacement symptom; `error` covers transient agent-side failures.
 * Everything deliberate (hangups, denials, admin, idle) stays
 * terminal. Consent-loop note: a retry against a Prompt-mode org
 * device re-prompts its owner ONCE — an unanswered prompt ends in
 * `consent_timeout`, which is terminal, so the loop self-limits.
 *
 * #2251 - one `error` is final: `limit: 'no_common_codec'`, the device finding
 * no codec in common with this browser's offer. Asking again would send the
 * same offer into the same refusal, so it is said, never retried.
 *
 * FR-129 - the device's two-factor refusals (`two_factor_required`,
 * `two_factor_invalid`, `two_factor_locked`) are never retried either: a
 * replay carries no code (it is one-shot) or the same spent one, so only the
 * person, typing a fresh code, can get past it. The viewer asks for one.
 */
export function isRetryableTerminateReason(reason: unknown, limit?: unknown): boolean {
  if (limit === 'no_common_codec') return false
  return reason === 'agent_disconnect' || reason === 'error'
}

/**
 * FR-27 P10 - the `rc:terminate` reason that means the PERSON AT THE DEVICE
 * ended the session (the banner's or the badge's Disconnect). Terminal like
 * every deliberate ending, and the one the viewer says out loud and offers
 * an explicit Reconnect for: re-asking a host that just sent you away is not
 * a retry, it is a new request, and it goes through consent like any other.
 * Only the device may claim it (the hub records a controller's claim as
 * `controller_hangup`), and pre-P10 agents never sent it, so a `true` here
 * is always the host's own word.
 */
export function endedByHost(reason: unknown): boolean {
  return reason === 'host_disconnect'
}

/**
 * `rc:error` codes that advance the reconnect ladder instead of
 * killing it. Only honoured while a reconnect cycle is active — a
 * user-initiated first connect hitting `agent_offline` should fail
 * fast and honestly. `agent_busy`: the old session's slot hasn't
 * freed yet (max_simultaneous_sessions=1). `agent_offline`: agent WS
 * mid-flap. `session_not_found`: stale state from the session we
 * already abandoned.
 */
export type ReadyRecoveryAction = 'proceed' | 'ignore' | 'reschedule' | 'fail'

/**
 * Decision for an inbound `rc:ready`. The old handler silently returned on
 * `!pc` or a gate mismatch, which parked the UI in `awaiting_consent`
 * FOREVER when the server's reply won a race against a client teardown
 * (2026-08-05 winhost-a incident: consent granted server-side, Ready
 * processed by nobody, session stuck in Negotiating, operator stuck at
 * "awaiting consent"). Gate mismatch = stale session, ignore; a missing
 * PeerConnection with retry args = reschedule through the ladder; without
 * args there is nothing to retry with = honest failure. Pure for tests.
 */
export function readyRecoveryAction(
  gateOk: boolean,
  hasPc: boolean,
  hasRetryArgs: boolean,
): ReadyRecoveryAction {
  if (!gateOk) return 'ignore'
  if (hasPc) return 'proceed'
  return hasRetryArgs ? 'reschedule' : 'fail'
}

/** What an inbound `rc:terminate` does, once it is known to be this session's. */
export type TerminateAction = 'keep-error' | 'reconnect' | 'close'

/**
 * Decision for an inbound `rc:terminate` that passed the session gate (a
 * `reconnecting` page has already ignored it). Pure for tests.
 *
 * - `keep-error`: this page already failed the session. Only `failWith` sets
 *   `error`, and it has torn everything down, so the terminate (typically the
 *   server's echo of the one the failing path sent) has nothing left to end.
 *   Turning the error into a plain `closed` would hide the error view, which is
 *   where the person reads why and where FR-100's "Trust the new key and
 *   connect" lives; field-caught on prod 2026-10-19, the button never showed.
 * - `reconnect`: an involuntary end, with the original request to replay.
 * - `close`: everything else; deliberate endings stay terminal.
 */
export function terminateAction(args: {
  phase: RcPhase
  retryable: boolean
  canReplay: boolean
}): TerminateAction {
  if (args.phase === 'error') return 'keep-error'
  if (args.retryable && args.canReplay && args.phase !== 'idle' && args.phase !== 'closed') {
    return 'reconnect'
  }
  return 'close'
}

export function isRetryableRcErrorCode(code: unknown): boolean {
  return code === 'agent_busy' || code === 'agent_offline' || code === 'session_not_found'
}

/**
 * #2251 - is this `rc:error` fallout of a session the server already ended?
 * After a scoped `rc:terminate` the phase is `closed` and the view shows that
 * end's own sentence. Frames that were in flight as it ended (the ICE
 * candidates a viewer trickles after an offer the device refused) come back as
 * errors scoped to that same session, `session_not_found`. They are not news:
 * failing on one replaced "This browser can't decode the video this device
 * sends" with "session ... not found" and turned a refusal into "The session
 * could not continue".
 */
export function isFalloutOfEndedSession(
  phase: string,
  errorSessionId: unknown,
  sessionId: string | null,
): boolean {
  return phase === 'closed' && typeof errorSessionId === 'string' && errorSessionId === sessionId
}

/**
 * Session-gate for inbound rc:* handlers: a message carrying a
 * session_id is only accepted when it matches the CURRENT session.
 * Messages without one (pre-session errors) always pass. Before this
 * gate, a stale `rc:terminate` from an abandoned session could kill
 * the fresh session that replaced it.
 */
export function sessionGateAllows(
  msgSessionId: unknown,
  currentSessionId: string | null,
): boolean {
  if (typeof msgSessionId !== 'string' || msgSessionId.length === 0) return true
  return currentSessionId !== null && msgSessionId === currentSessionId
}

/** #1631 - what the `rc:session.created` handler does with a create. */
export type SessionCreatedAction = 'adopt' | 'ignore' | 'terminate'

/**
 * #1631 - decide what an inbound `rc:session.created` means to THIS
 * composable.
 *
 * Outside `requesting` nothing is expected. A create naming the session we
 * already track is the #1045 coalesce echo (the server re-affirming our live
 * session after a duplicate request on this socket) and is ignored; any
 * other is a ghost the server would otherwise hold pinned to the agent until
 * the consent timeout, so it is released (`terminate`).
 *
 * Inside `requesting` the create is ours ONLY if it names the agent we asked
 * for. The server always sends `agent_id`
 * (`crates/remote_control/src/signaling.rs` `ServerMsg::SessionCreated`), and
 * a create for a different agent while we wait is exactly the device-switch
 * race: A's late create landing while B's request is in flight. The old
 * inline logic adopted it, and B's viewer then drove A. A create without an
 * `agent_id`, or one arriving while the requested agent is not known, is
 * adopted as before: the guard refuses only what it can prove foreign, so a
 * server that omitted the field could never brick Connect.
 */
/**
 * FR-85 P3c — does the session's EFFECTIVE grant (`rc:session.created`'s
 * `permissions`) hold RECORD? Never assumed: an older server that sends no
 * grant cannot have checked who may record, so absent means no. Each bit is
 * matched by equality, never as a prefix.
 */
export function grantHoldsRecord(permissions: unknown): boolean {
  return (
    typeof permissions === 'string' &&
    permissions.split('|').some((p) => p.trim() === 'RECORD')
  )
}

function grantHoldsFiles(permissions: unknown): boolean {
  return typeof permissions === 'string' && permissions.split('|').some(p => p.trim() === 'FILES')
}

/**
 * FR-85 P3c — open the session's `record` channel from its grant: once per
 * PeerConnection, and only on a grant that holds RECORD (the device answers a
 * channel without it `not_granted`). Reliable and ordered, because a
 * download's chunks carry no offsets. Returns the channel it opened, or null.
 *
 * ⚠️ Called from `rc:session.created`, never beside `files` in `connect()`.
 * Those channels are made BEFORE the session request goes out, when no grant
 * has been seen, so a gate there is always closed and the channel never
 * exists: the Record button showed and did nothing (P3c's first cut, caught
 * before merge). The offer is built on `rc:ready`, which follows the create,
 * so a channel opened here is in it.
 */
export function openRecordChannel(
  pc: Pick<RTCPeerConnection, 'createDataChannel'> | null,
  channels: Record<string, RTCDataChannel>,
  permissions: unknown,
): RTCDataChannel | null {
  if (!pc || channels.record || !grantHoldsRecord(permissions)) return null
  channels.record = pc.createDataChannel('record', { ordered: true })
  return channels.record
}

export function sessionCreatedAction(
  phase: RcPhase,
  msg: { session_id?: unknown; agent_id?: unknown },
  trackedSessionId: string | null,
  requestedAgentId: string | null,
  isExternal: boolean,
): SessionCreatedAction {
  if (phase !== 'requesting') {
    if (typeof msg.session_id === 'string' && msg.session_id === trackedSessionId) {
      return 'ignore'
    }
    return 'terminate'
  }
  // FR-52 — an external session's agent_id is always the all-zero placeholder
  // (an outsider never learns the device's real id), so it can never equal
  // `requestedAgentId` ("ext:<code>"), and the foreign-agent guard below would
  // terminate every legitimate external session the instant it's created. The
  // device-switch race that guard exists for (#1631) has no external
  // equivalent: connect() only ever has one external request in flight per
  // composable, and a late create from an abandoned EARLIER attempt is the
  // abandoned-requests registry's job, not this live-phase check's.
  if (isExternal) return 'adopt'
  if (
    typeof msg.agent_id === 'string'
    && msg.agent_id !== ''
    && requestedAgentId !== null
    && msg.agent_id !== requestedAgentId
  ) {
    return 'terminate'
  }
  return 'adopt'
}

/** The slice of the WS store the late-create terminator needs. */
export interface AbandonedRequestIo {
  onRcMessage(t: string, handler: (msg: any) => void): () => void
  sendRaw(msg: unknown): void
}

export interface AbandonedRequestRegistry {
  /** Watch for the late create of a request to `agentId` that no composable
   *  will answer for any more, and release it when it lands. Re-arming
   *  replaces the previous entry and restarts its window. */
  arm(agentId: string): void
  /** Stop watching: the caller is about to request `agentId` again and wants
   *  the session the hub coalesces onto, not a terminate under its feet. */
  disarm(agentId: string): void
  /** Entries currently armed (tests). */
  readonly size: number
}

type AbandonedRequestEntry = { unsub: () => void; timer: ReturnType<typeof setTimeout> }

/**
 * #1631 - a bounded terminator for `rc:session.created`s that answer a
 * request whose composable is gone.
 *
 * `disconnect()` removes this composable's handlers, so a create landing
 * after the view unmounted mid-request (the operator picked another device in
 * the nav, or hung up before the server answered) had nobody to release it:
 * the hub kept the session pinned to the agent until the consent timeout, and
 * the next Connect on that agent bounced off `agent_busy`.
 *
 * The entries live at MODULE scope (`ABANDONED_REQUESTS`), shared by every
 * composable instance, because the instance that armed one is gone by the
 * time the create arrives. `connect()` disarms its agent right before it
 * sends, so A -> B -> A keeps the session the hub coalesces onto instead of
 * terminating it under the new viewer (coalescing is same-socket +
 * same-agent: `crates/modules/fleet/src/hub.rs`, `request_session`). Terminate
 * is idempotent on the hub, so this and a still-mounted sibling composable
 * both releasing one ghost is harmless. An entry disarms itself after
 * `windowMs`.
 */
export function createAbandonedRequestRegistry(
  io: AbandonedRequestIo,
  windowMs: number = RC_LATE_CREATE_WINDOW_MS,
  entries: Map<string, AbandonedRequestEntry> = new Map(),
): AbandonedRequestRegistry {
  function disarm(agentId: string) {
    const entry = entries.get(agentId)
    if (!entry) return
    entries.delete(agentId)
    clearTimeout(entry.timer)
    entry.unsub()
  }
  function arm(agentId: string) {
    disarm(agentId)
    const unsub = io.onRcMessage('rc:session.created', (msg) => {
      if (!msg || msg.agent_id !== agentId) return
      if (typeof msg.session_id === 'string' && msg.session_id) {
        console.warn(
          '[rc] late rc:session.created for an abandoned request to',
          agentId,
          '- releasing the session',
        )
        io.sendRaw({
          t: 'rc:terminate',
          session_id: msg.session_id,
          reason: 'controller_hangup',
        })
      }
      disarm(agentId)
    })
    const timer = setTimeout(() => disarm(agentId), windowMs)
    entries.set(agentId, { unsub, timer })
  }
  return {
    arm,
    disarm,
    get size() {
      return entries.size
    },
  }
}

/** #1631 - module-level registry state; see `createAbandonedRequestRegistry`. */
const ABANDONED_REQUESTS = new Map<string, AbandonedRequestEntry>()

/** Stall decision table — see the constants docblock above. */
export function nextStallAction(
  stallTicks: number,
  deadTicks: number = stallTicks,
): 'none' | 'probe' | 'reconnect' {
  if (deadTicks >= RC_STALL_FAIL_TICKS) return 'reconnect'
  if (stallTicks >= RC_STALL_MEDIA_FAIL_TICKS) return 'reconnect'
  if (stallTicks === RC_STALL_PROBE_TICKS) return 'probe'
  if (stallTicks > RC_STALL_PROBE_TICKS && (stallTicks - RC_STALL_PROBE_TICKS) % RC_STALL_REPROBE_TICKS === 0)
    return 'probe'
  return 'none'
}

/**
 * rcfix 2026-11-04 — one tick's transport-dead count: reset by ANY inbound
 * progress (media, or bytes on the selected candidate pair), and by the agent
 * having said this session produces no pixels, as `nextStallTicks`.
 */
export function nextDeadTicks(
  prev: number,
  mediaAdvanced: boolean,
  transportAdvanced: boolean,
  agentSaidNoPixels: boolean,
): number {
  return mediaAdvanced || transportAdvanced || agentSaidNoPixels ? 0 : prev + 1
}

/**
 * rcfix 2026-11-04 — payload bytes received on the SELECTED candidate pair:
 * RTP, RTCP and SCTP (every data channel), never ICE checks. `0` when the
 * browser reports no selected pair, which the watchdog reads as "no
 * transport evidence" (the pre-rcfix behaviour).
 */
export function transportBytesReceived(report: RTCStatsReport): number {
  let selectedId = ''
  const pairs = new Map<string, { bytes: number; nominated: boolean; succeeded: boolean }>()
  report.forEach((raw) => {
    const s = raw as { type?: string } & Record<string, unknown>
    if (s.type === 'transport' && typeof s.selectedCandidatePairId === 'string') {
      selectedId = s.selectedCandidatePairId
    } else if (s.type === 'candidate-pair' && typeof s.id === 'string') {
      pairs.set(s.id, {
        bytes: typeof s.bytesReceived === 'number' ? s.bytesReceived : 0,
        nominated: s.nominated === true,
        succeeded: s.state === 'succeeded',
      })
    }
  })
  const sel = selectedId ? pairs.get(selectedId) : undefined
  if (sel) return sel.bytes
  // Firefox has no `transport.selectedCandidatePairId`: the nominated,
  // succeeded pair is the selected one.
  let best = 0
  for (const p of pairs.values()) if (p.nominated && p.succeeded) best = Math.max(best, p.bytes)
  return best
}

/**
 * FR-93 — one media-watchdog tick's stall count. Pure so the rule is testable.
 *
 * Progress resets it, and so does the agent having SAID this session will
 * produce no pixels (`rc:media-unavailable`, FR-80). Silence is then the
 * expected state, not a stall. Counted anyway, the watchdog probed with a
 * keyframe nobody could answer, re-created the session (which took the
 * reason off the screen), and after three rounds backed off with "its
 * network may be blocking the connection", which was false. Measured on the
 * FR-93 lab: every attempt received the reason, and every attempt was torn
 * down 10 s later.
 */
export function nextStallTicks(prev: number, advanced: boolean, agentSaidNoPixels: boolean): number {
  return advanced || agentSaidNoPixels ? 0 : prev + 1
}

/** The counters one media-watchdog tick compares. */
export interface MediaProgress {
  rtpBytes: number
  vp9Frames: number
  hevcFrames: number
}

/**
 * FR-131 P2 (upstream FR-135 R1) — did media advance since the last tick, on
 * the transport this session actually uses? Pure so the rule is testable.
 *
 * A data-channel path that has decoded a frame IS the session's transport, so
 * its RTP counter says nothing about the picture: bytes on a silent video
 * m-section must not hold off a re-create while the canvas is frozen. Before
 * that first frame RTP still counts, because the viewer opens its channel
 * speculatively and an agent that ignores it sends RTP instead. A path taken
 * down reads zero frames, so a `<video>` fallback is judged on RTP again.
 * `transportOnly` false is the old rule, any of the three, for the kill switch.
 */
export function mediaAdvanced(prev: MediaProgress, cur: MediaProgress, transportOnly: boolean): boolean {
  if (cur.vp9Frames > prev.vp9Frames || cur.hevcFrames > prev.hevcFrames) return true
  const onDataChannel = transportOnly && (cur.vp9Frames > 0 || cur.hevcFrames > 0)
  return !onDataChannel && cur.rtpBytes > prev.rtpBytes
}

/**
 * FR-93 — is a session that is ending "dead air" (it reached `connected`
 * and never delivered a frame)? Not when the agent said why there are no
 * frames: that message came over the control channel, which is itself proof
 * that the path to this browser works. Dead air raises the reconnect floor
 * and tells the operator the device's network may be blocking them.
 */
export function isDeadAir(s: {
  mediaEverFlowed: boolean
  connected: boolean
  agentSaidNoPixels: boolean
}): boolean {
  return !s.mediaEverFlowed && s.connected && !s.agentSaidNoPixels
}

/**
 * PR-1 rehome: how many consecutive `agent_on_other_pod` errors trigger
 * a socket re-key + redial before we stop cycling the socket. Past the
 * cap the dial inputs are evidently not the problem (a parked agent
 * still converging server-side, or a stale directory record) and the
 * retry rides the normal infinite ladder instead (rc.23: no terminal).
 */
export const RC_REHOME_MAX_REDIALS = 6

export type RehomeAction = 'redial_retry' | 'ladder_only'

/**
 * Decision for one `agent_on_other_pod` occurrence. `consecutive` is
 * 1-based (incremented before the call) and resets on any successful
 * connect or user-initiated action. Pure for unit tests.
 */
export function rehomeRetryDecision(consecutive: number): RehomeAction {
  return consecutive <= RC_REHOME_MAX_REDIALS ? 'redial_retry' : 'ladder_only'
}

/**
 * The tenant whose pod the rc session must originate from: the AGENT's
 * org. An explicit id (threaded from the view; authoritative for
 * cross-org device modals) wins over the page URL. Pure for tests.
 */
export function expectedOrgTid(
  explicitOrgId: string | null | undefined,
  pathname: string,
): string | null {
  if (explicitOrgId && /^[0-9a-f]{24}$/.test(explicitOrgId)) return explicitOrgId
  return appRoutePath(pathname).match(/^\/tenant\/([0-9a-f]{24})\b/)?.[1] ?? null
}

/**
 * FR-115 P4b — the TURN pre-fetch path. Naming the device and its org lets
 * the server charge the relay to the org that pays (it checks that the
 * caller is a member and the device is live there, and issues uncharged
 * credentials otherwise). Without both ids, the plain path, as before.
 */
export function turnCredsPath(agentId: string, orgTid: string | null): string {
  const hex = /^[0-9a-f]{24}$/
  if (!orgTid || !hex.test(orgTid) || !hex.test(agentId)) return '/turn/credentials'
  return `/turn/credentials?tenant_id=${orgTid}&agent_id=${agentId}`
}

/**
 * FR-52 P4e — what an EXTERNAL session rests on: the device, named by its
 * connect code (an outsider never learns its internal id), and the login the
 * device verified. Held in memory for one session and zeroed when it ends.
 */
export interface ExternalSessionAuth {
  connectCode: string
  attemptId: string
  appKey: Uint8Array
  /**
   * FR-115 P3b (O6) — the org (hex) the outsider runs this session for: its
   * concurrent-session slots are the ones the session takes. Absent: the
   * server takes their only org, or counts the account with Free's quota.
   */
  chargeOrg?: string | null
}

/** An external viewer asked to offer or answer with no login in hand. */
export const EXTERNAL_LOGIN_GONE =
  'This session needs a fresh login. Connect again with the device password.'
/** The device's answer did not carry the login's seal over its certificate. */
export const EXTERNAL_ANSWER_UNSEALED =
  'The device could not be verified, so the session was not started. Nothing was shown or sent.'
/** Every automatic retry ends here for an external session (spec decision 10). */
export const EXTERNAL_SESSION_ENDED =
  'The session ended. A session from outside the organization cannot resume on its own: connect again with the device password.'

/**
 * FR-100 P2a — the device answered with another identity key than the one
 * this browser pinned for it. The two fingerprints are shown so a person can
 * compare them with the device's own.
 */
export function peerAuthKeyChangedMessage(was: string | null, now: string | null): string {
  const keys = was && now ? rcT('remote.viewer.err.keyChangedKeys', { was, now }) : ''
  return rcT('remote.viewer.err.keyChanged', { keys })
}
/** FR-100 P2a — the device's signature does not verify over this session. */
export const PEER_AUTH_BAD_SIGNATURE =
  "The device's answer carried a signature that does not verify for this session, so the session was not started. Nothing was shown or sent."

/**
 * User-facing text for `rc:error` codes. Server prose can carry
 * internals (pod IPs, agent hexes) and must never render for codes we
 * know; unknown codes fall back to the server message so genuinely
 * novel failures stay diagnosable.
 */
export function friendlyRcError(code: unknown, serverMessage: unknown): string {
  switch (code) {
    case 'agent_on_other_pod':
      return rcT('remote.viewer.err.agent_on_other_pod')
    case 'agent_offline':
      return rcT('remote.viewer.err.agent_offline')
    case 'agent_busy':
      return rcT('remote.viewer.err.agent_busy')
    // FR-115 P3 — the org's plan cap on sessions at once. The server's
    // sentence names who holds the slot and on which device (our own
    // words, built from names, never internals), so it is shown as is.
    // Not retryable: waiting does not free a slot someone is using.
    case 'org_session_limit':
      return (
        (typeof serverMessage === 'string' && serverMessage)
        || rcT('remote.viewer.err.org_session_limit')
      )
    case 'forbidden':
      return rcT('remote.viewer.err.forbidden')
    case 'invalid_token':
      return rcT('remote.viewer.err.invalid_token')
    default:
      return (
        (typeof serverMessage === 'string' && serverMessage)
        || (typeof code === 'string' && code)
        || 'signalling error'
      )
  }
}

/**
 * FR-27 - user-facing text for a session that ended before it started.
 *
 * These used to render as the raw enum name (`user_denied`,
 * `consent_timeout`), which is unhelpful on its own and was, until FR-27,
 * frequently WRONG: the agent's own prompt timeout came back as a bare
 * `granted: false`, so "nobody was at the machine" reached the controller as
 * "the user denied your request". The agent now says which it was, and the
 * three outcomes need three different next steps from whoever reads this.
 *
 * Returns `null` for a nominal end (hangups, idle timeouts) so the caller can
 * stay silent - an alert on a normal disconnect is noise.
 */
export function friendlyEndReason(reason: unknown, limit?: unknown): string | null {
  // FR-101 P4b — a limit the organization set ended it (`rc:terminate`'s
  // `limit`). Said as such: "idle" would be the wrong story for someone who
  // was working the whole time.
  if (reason === 'idle_timeout' && limit === 'max_duration') {
    return rcT('remote.viewer.end.maxDuration')
  }
  // P4b-2 — the device ended it after its idle limit: no input and no
  // change on the screen for that long. Whoever reads this was most likely
  // away, so it says what happened rather than staying silent.
  if (reason === 'idle_timeout' && limit === 'idle') {
    return rcT('remote.viewer.end.idle')
  }
  // #2251 - the device sends its picture on the WebRTC track in a codec this
  // browser did not offer, so no retry can work. Said once, with what would
  // help, where the viewer used to retry without a word.
  if (reason === 'error' && limit === 'no_common_codec') {
    return rcT('remote.viewer.end.noCommonCodec')
  }
  switch (reason) {
    // FR-130 §2.5 — an admin's end said nothing; so did a resume the server
    // refused because this person may no longer control the device.
    case 'admin_terminated':
      return rcT('remote.session.endedByAdmin')
    case 'user_denied':
      return rcT('remote.viewer.end.user_denied')
    case 'consent_timeout':
      return rcT('remote.viewer.end.consent_timeout')
    case 'no_prompt_surface':
      return rcT('remote.viewer.end.no_prompt_surface')
    case 'error':
      return rcT('remote.viewer.end.error')
    default:
      // FR-129 - the device asked for a two-factor code, or refused the one
      // it got. In the interface language: the viewer asks for a code next to
      // these words.
      return asTwoFactorRefusal(reason) ? twoFactorRefusalText(String(reason)) : null
  }
}

/**
 * FR-101 P4b-2b — whole seconds left on the device's idle countdown, rounded
 * up so the banner never reads 0 while the session still stands; never below
 * zero. `null` when no warning stands. Pure so the rounding is testable.
 */
export function idleSecondsLeft(endsAt: number | null, nowMs: number): number | null {
  if (endsAt === null) return null
  return Math.max(0, Math.ceil((endsAt - nowMs) / 1000))
}

/** Degraded classification — pure so the priority order is testable. */
export function classifyDegraded(inp: {
  pcState: string | null
  wsConnected: boolean
  stallTicks: number
  /** FR-130 — the session is held: its device's socket dropped (`rc:session.detached`). */
  held?: boolean
}): RcDegradedReason | null {
  if (inp.pcState === 'disconnected') return 'transport_unstable'
  if (inp.stallTicks >= RC_STALL_PROBE_TICKS) return 'media_stalled'
  if (inp.held) return 'signalling_offline'
  if (!inp.wsConnected) return 'signalling_offline'
  return null
}

/**
 * Parse an inbound `control` data-channel message into a typed
 * value. Returns `null` for any non-JSON, non-string, or unknown
 * envelope shape so the caller can no-op silently. Recognised
 * variants:
 *   - `rc:host_locked` — boolean lock-state flip (agents 0.2.3+)
 *   - `rc:desktop_changed` — input desktop name (agents 0.3.0+
 *     SYSTEM-context worker; emitted on `try_change_desktop`
 *     Switched). Powers the secondary "On Winlogon" chip.
 * Future agent → browser control messages (rc:cursor-shape,
 * rc:dpi-change, ...) layer on the same parse-by-`t` switch.
 * Unknown `t` values fall through to `null` so older browsers
 * stay forward-compatible with newer agents.
 *
 * Exported for unit testing. Production code should consume the
 * already-applied `hostLocked` / `currentDesktop` refs from the
 * composable.
 */
export type RcLogsFetchReply = {
  ok: boolean
  /** Absolute path of the file the lines came from (when ok). */
  path?: string
  /** One string per line, in file order (oldest first). */
  lines?: string[]
  /** True when the file had more lines than were returned. */
  truncated?: boolean
  /** Error message when ok = false. */
  error?: string
}

/** rc.87 — the agent's real encoder info, sent over the control DC
 *  when a DC video pump opens its encoder. Lets the stats badge show
 *  the truth (e.g. "VP9 4:2:0 HW vp9_qsv") instead of the hardcoded
 *  "VP9 4:4:4 SW". `codec` is the negotiation vocabulary ("h265"/
 *  "vp9"); `chroma` is "yuv420"/"yuv444". `transport` (relay-escape) is
 *  "relay"/"direct" — WHICH ICE path this session took; the agent
 *  re-sends the message when the path changes mid-session. '' from
 *  agents older than the field. */
/** FR-80 — the codec a WebCodecs configuration string names, for the status
 *  pill's label before `rc:video-info` arrives. Pure + exported so the tests
 *  lock it.
 *
 *  Before this the pill hardcoded `VP9` whenever the DataChannel worker was
 *  active — and that worker serves VP9, AV1 and H.264 alike (its log prefix is
 *  a legacy name, not a codec). So an H.264 session that never received a
 *  frame reported "VP9 4:4:4", and the operator chasing a black screen was
 *  sent to the codec picker instead of the host's capture failure (field,
 *  2026-09-08). The decoder's own configuration is the one codec fact the
 *  viewer owns before the agent speaks; everything else it must be told. */
export function codecLabelFromDecoderConfig(codec: string | null | undefined): string {
  if (!codec) return ''
  const c = codec.toLowerCase()
  if (c.startsWith('avc1') || c.startsWith('avc3')) return 'H.264'
  if (c.startsWith('hev1') || c.startsWith('hvc1')) return 'H.265'
  if (c.startsWith('av01')) return 'AV1'
  if (c.startsWith('vp09') || c === 'vp9') return 'VP9'
  if (c.startsWith('vp8')) return 'VP8'
  return ''
}

/** FR-80 — the agent's answer to "why is there no picture?".
 *
 *  Sent once per session, as soon as the host knows its capture backend will
 *  produce nothing — which is BEFORE any frame, and therefore before
 *  `rc:video-info`, the message a pump with no frames never reaches. That gap
 *  is the whole reason this type exists: on 2026-09-08 a macOS Screen
 *  Recording grant invalidated by a signing-identity change produced a black
 *  canvas, a stall, and no explanation anywhere the operator could see.
 *
 *  `code` is a closed vocabulary today (`permission`, `no_display`,
 *  `not_built`, `backend_error`) but is typed as a string on purpose: a newer
 *  agent may name a cause this bundle has never heard of, and its `hint` is
 *  still worth showing. */
export interface RcMediaUnavailable {
  code: string
  /** The backend's own error text, capped agent-side. May be empty. */
  detail: string
  /** The operator-facing sentence, composed by the agent because only it
   *  knows which OS it is on. May be empty from an older agent. */
  hint: string
}

/** FR-97 P3c-1 — `rc:audio-unavailable`: this session's audio track will carry
 *  no sound, and why. The audio twin of `rc:media-unavailable`, with the same
 *  shape. Before it, a host that could not capture its sound sent silence and
 *  said nothing, and a Linux host sent its microphone instead.
 *
 *  `code` is `no_monitor`, `source_not_found`, `no_output`, `backend_error` or
 *  `not_supported` today, typed as a string so a newer agent's code still
 *  shows its `hint`. */
export type RcAudioUnavailable = RcMediaUnavailable

/** FR-93 P1 — `rc:input-reach`: this session's mouse and keyboard will NOT
 *  reach the whole desktop. Sent once, and only then; a session that reaches
 *  everything sends nothing. An injector that reaches nothing does not fail
 *  (XTest into Xwayland succeeds and moves nobody's pointer), so before this
 *  a session on a GNOME Wayland host looked interactive and did nothing.
 *
 *  `reach` is `none` or `xwayland_only` today, typed as a string on purpose:
 *  a newer agent's value still carries a `reason` worth showing. */
export interface RcInputReach {
  reach: string
  /** The agent's own words: what it found, and the key that would fix it. */
  reason: string
}

/** FR-93 P2d-2 — `rc:media-waiting`: this session's capture is waiting for the
 *  person at the screen to answer a dialog (the desktop portal's "share your
 *  screen"). Sent once per open that waits, about 2 s in, because a restore
 *  token answers sooner with no dialog at all. Until `deadlineMs` the media
 *  watchdog does not count the silence as a stall. Before this the viewer
 *  re-created the session every 10 s, so the session the person finally
 *  answered for was rarely the one on screen.
 *
 *  `for` is `person_at_screen` (a dialog), from P5b `screen_unlock` (GNOME's
 *  lock screen, #2145), from P3e `display_wake` (a display switched off, DRM),
 *  from P5f `session_away` (a user switch), or from P5h `host_sleep` (the
 *  computer going to sleep); `mediaWaitingCopy` words each.
 *  It is typed as a string on purpose: a newer agent may wait for something
 *  else, and its `hint` still reads. */
export interface RcMediaWaiting {
  for: string
  /** When the dialog gives up, on THIS browser's clock: the agent sends how
   *  long is left (`waits_ms`), not a time of day, so the two clocks never
   *  have to agree. */
  deadlineMs: number
  /** The operator-facing sentence, composed by the agent. May be empty. */
  hint: string
}

/** FR-93 P2d-2 — slack past the dialog's deadline before the watchdog counts
 *  stalls again. The agent's waiter outlives the request by 5 s, and the
 *  reason it then sends (`rc:media-unavailable`) has to reach us. */
export const RC_MEDIA_WAITING_GRACE_MS = 10_000

/** FR-93 P2d-2 — is the agent still saying it waits for the person at the
 *  screen? Pure so the watchdog's rule is testable. */
export function agentIsWaiting(waiting: RcMediaWaiting | null, nowMs: number): boolean {
  return waiting !== null && nowMs < waiting.deadlineMs + RC_MEDIA_WAITING_GRACE_MS
}

/** FR-93 P5j — the wait a redial keeps on screen. A computer that said it was
 *  going to sleep keeps saying so while this viewer redials it: the dead link
 *  is the sleep's consequence, not news. Before this, the redial's teardown
 *  cleared the notice, and a request to a sleeping computer sits in
 *  awaiting_consent: the stage read "Waiting for the agent to allow the
 *  connection…" until the computer was back (0.4.142 in the lab: 48 s that
 *  named no reason, the last 19 of them after the wake). Its deadline is
 *  spent, so it holds nothing back: a
 *  new session that stays silent is re-created on the usual clock. Any other
 *  wait belonged to the session that ended. The next session's own report
 *  replaces it, and its first frame ends it. */
export function waitKeptAcrossReconnect(
  waiting: RcMediaWaiting | null,
  nowMs: number,
): RcMediaWaiting | null {
  if (waiting?.for !== 'host_sleep') return null
  return {
    ...waiting,
    deadlineMs: Math.min(waiting.deadlineMs, nowMs - RC_MEDIA_WAITING_GRACE_MS),
  }
}

/** FR-93 P5j — is this the sleep notice a redial kept? A session that connects
 *  ends it: the computer evidently woke, and the session reports its own wait
 *  or its frames. A notice of the live session (its deadline not spent: an ICE
 *  flap the same session recovers from) is not one. */
export function isKeptSleepNotice(waiting: RcMediaWaiting | null, nowMs: number): boolean {
  return waiting?.for === 'host_sleep' && !agentIsWaiting(waiting, nowMs)
}

/** FR-93 P5f — how long after a notice arrives a frame the watchdog counts may
 *  still have come in before it: one stats poll (`STATS_POLL_MS`) and its
 *  latency, on the RTP path. */
export const RC_MEDIA_WAITING_SETTLE_MS = 1_000

/** FR-93 P5f — does a watchdog tick that saw media advance end the agent's
 *  wait? Only when the interval it counted (since `intervalFromMs`) began a
 *  settle time after the notice arrived. The agent's last frames travel on the
 *  video channel and its notice on the control one, so a frame sent just
 *  before the notice can be counted just after it. Measured on the FR-93 lab:
 *  that frame cleared the notice, and the watchdog re-created the session
 *  10 s later. Pure so the rule is testable. */
export function advanceEndsWait(
  advanced: boolean,
  intervalFromMs: number,
  waitingSinceMs: number,
): boolean {
  return advanced && intervalFromMs >= waitingSinceMs + RC_MEDIA_WAITING_SETTLE_MS
}

/** FR-93 P5b — the waiting overlay's words, by what the agent waits for. */
export interface RcMediaWaitingCopy {
  /** The overlay's headline. */
  title: string
  /** The status chip's words after "connected · ". */
  status: string
  /** Whether the deadline reads as a request that ends ("If nobody answers…"). */
  showsDeadline: boolean
}

/** FR-93 P5b — `screen_unlock` is GNOME's lock screen (#2145): a per-user
 *  install sees nothing past it, the picture comes back by itself after the
 *  unlock, and no request ends, so there is no "if nobody answers". Anything
 *  else, a `for` from a newer agent included, reads as the person at the
 *  screen being asked (P2d-2); the agent's hint says the rest. */
export function mediaWaitingCopy(waitingFor: string): RcMediaWaitingCopy {
  if (waitingFor === 'screen_unlock') {
    return {
      title: rcT('remote.viewer.waiting.screen_unlock.title'),
      status: rcT('remote.viewer.waiting.screen_unlock.status'),
      showsDeadline: false,
    }
  }
  // FR-93 P3e — the display went to sleep. Input wakes it, this viewer's
  // too when it controls the computer, and nothing ends on its own.
  if (waitingFor === 'display_wake') {
    return {
      title: rcT('remote.viewer.waiting.display_wake.title'),
      status: rcT('remote.viewer.waiting.display_wake.status'),
      showsDeadline: false,
    }
  }
  // FR-93 P5f — a user switch put this user's session in the background; it
  // comes back when that session is on screen again, and nothing ends.
  if (waitingFor === 'session_away') {
    return {
      title: rcT('remote.viewer.waiting.session_away.title'),
      status: rcT('remote.viewer.waiting.session_away.status'),
      showsDeadline: false,
    }
  }
  // FR-93 P5h — the computer is going to sleep. Nothing here wakes it; the
  // viewer reconnects by itself once it does, and nothing ends on its own.
  if (waitingFor === 'host_sleep') {
    return {
      title: rcT('remote.viewer.waiting.host_sleep.title'),
      status: rcT('remote.viewer.waiting.host_sleep.status'),
      showsDeadline: false,
    }
  }
  return {
    title: rcT('remote.viewer.waiting.person.title'),
    status: rcT('remote.viewer.waiting.person.status'),
    showsDeadline: true,
  }
}

export interface RcVideoInfo {
  codec: string
  encoder: string
  hardware: boolean
  chroma: string
  transport: string
  /** rc.199 — native (pre-downscale) capture dims. The viewer compares them
   *  against the decoded frame size to tell whether the stream is capped and,
   *  by `transport`, why ("· relay-limited"). `0` when the agent didn't report
   *  them (older agents) — the badge then omits the annotation. */
  native_w: number
  native_h: number
  /** P5 — how many viewers share this encoded stream (agent-side
   *  shared-floor pipeline). `1` (or absent on pre-P5 agents) = solo;
   *  `>1` = the stream's rate/dials are floor-merged across viewers and
   *  the stats badge shows "shared ×N" to explain a capped stream. */
  viewers: number
  /** FR-33 P3 — WHY the transport is `relay`, when the agent can name it.
   *  `'lan-captured'` = a VPN on the agent's host captures its LAN prefix and
   *  this viewer sits inside that prefix, so the LAN pair could never form;
   *  the pill reads `relay · VPN captures the host's LAN`. Absent from older
   *  agents and whenever the relay has another cause (e.g. a symmetric NAT
   *  toward an off-LAN viewer) — then the pill stays plain `relay`. */
  transport_reason?: string
  /** FR-70 P1 — WHY the stream is encoded below the operator's resolution
   *  choice, when it is: the agent's rung reason (`'slow-link-cap'`,
   *  `'priority-cap'`, `'soft-cap'`, `'refined-cap'`). Present ONLY while
   *  the agent's effective target differs from the user's, and re-sent
   *  whenever the cap engages, moves or lifts. Absent from older agents —
   *  the pill then falls back to the transport-only `relay-limited` guess,
   *  whose advice (Priority → Sharper) is wrong for the slow-link profile:
   *  that cap is resolved once at pump start from the pair's REMEMBERED rate
   *  and lifts only on a later session. */
  cap_reason?: string
  /** FR-70 P1 — a short human detail for `cap_reason`, e.g.
   *  `'remembered 200 kbps'` for the slow-link profile. */
  cap_detail?: string
  /** FR-93 P2 — the Linux arm serving this session: `'drm'`, `'mutter'`,
   *  `'portal'` or `'x11'`. Absent from Windows, macOS and older agents. */
  capture_arm?: string
  /** FR-93 P2 — did a person at the screen have to allow this capture?
   *  `true` only for the portal. Present exactly when `capture_arm` is. */
  attended?: boolean
  /** FR-119 P1 — the frame rate the stream runs at. Present only from an agent
   *  advertising `fps-high` (`composables/frameRate.ts`). */
  fps?: number
  /** FR-119 P1 — the viewer's `rc:fps` ask and why the agent did not grant it
   *  (`'unproven'`, `'constrained'`). Present together, only when refused. */
  fps_asked?: number
  fps_reason?: string
  /** FR-119 P2b — the stream runs at a rate granted as a trial. */
  fps_trial?: boolean
  /** FR-119 P2b-3 — the host screen's refresh rate, when the agent read it. */
  refresh_hz?: number
  /** The rate a session measured this host's software VP9 4:4:4 encoder
   *  delivering at its smallest size, sent only when that was too slow to be
   *  worth picking (a one-core server). See `SW_SUSTAIN_PICK_FLOOR_FPS`. */
  sw_sustain_fps?: number
}

/** FR-93 P2 (FR-45 AC8 option b) — the capture pill: which Linux arm serves
 *  this session, and whether anyone at the screen was asked. DRM and mutter
 *  capture without asking, so the operator should be able to see that they
 *  did. `''` when the agent did not say (Windows, macOS, older agents).
 *  Unknown arms from a newer agent are shown as they are named: the rule for
 *  every additive wire string. */
export function captureArmLabel(vi: RcVideoInfo | null | undefined): string {
  const arm = vi?.capture_arm
  if (!arm) return ''
  const name = arm === 'drm'
    ? rcT('remote.viewer.capture.drm')
    : arm === 'mutter'
      ? rcT('remote.viewer.capture.mutter')
      : arm === 'portal'
        ? rcT('remote.viewer.capture.portal')
        : arm === 'x11'
          ? 'X11'
          : arm
  if (arm === 'x11') return name
  return `${name} · ${vi?.attended ? rcT('remote.viewer.capture.attended') : rcT('remote.viewer.capture.asksNobody')}`
}

/** FR-70 P1 — the resolution pill's annotation for a stream encoded below
 *  the agent's native panel: names the cap in force from the agent's own
 *  report, so an overridden `Native` pick is never silent. `''` when the
 *  stream is not below native, or when nothing about it is known.
 *
 *  Pure so it unit-tests: `vi` = the last `rc:video-info`, `w`/`h` = the
 *  decoded frame size. A pre-P1 agent reports no `cap_reason`; then, and
 *  only on a relay, the old transport-derived guess stands. */
export function resolutionCapAnnotation(
  vi: RcVideoInfo | null | undefined,
  w: number,
  h: number,
): string {
  const nw = vi?.native_w ?? 0
  const nh = vi?.native_h ?? 0
  if (!vi || nw <= 0 || nh <= 0 || !(w < nw || h < nh)) return ''
  const native = rcT('remote.viewer.cap.nativeDims', { w: nw, h: nh })
  switch (vi.cap_reason) {
    case 'slow-link-cap':
      return ` · ${rcT('remote.viewer.cap.pillSlowLink')}${vi.cap_detail ? ` (${vi.cap_detail})` : ''} · ${native}`
    case 'priority-cap':
      return ` · ${rcT('remote.viewer.cap.pillPriority')} · ${native}`
    case 'soft-cap':
      return ` · ${rcT('remote.viewer.cap.pillSoft')} · ${native}`
    case 'refined-cap':
      return ` · ${rcT('remote.viewer.cap.pillRefined')} · ${native}`
    case undefined:
      // Pre-P1 agent: the rc.199 guess, relay-only.
      return vi.transport === 'relay' ? ` · ${rcT('remote.viewer.cap.pillRelayLimited', { native })}` : ''
    default:
      return ` · ${vi.cap_reason} · ${native}`
  }
}

/** FR-70 P1 — the Resolution setting's explanation when the operator's
 *  choice is overridden by the agent: what is capping, why, and what lifts
 *  it. `''` when nothing is overridden (or the agent is older than P1). */
export function resolutionOverrideHint(vi: RcVideoInfo | null | undefined, w: number, h: number): string {
  if (!vi?.cap_reason || !w || !h) return ''
  const box = `${w}×${h}`
  switch (vi.cap_reason) {
    case 'slow-link-cap':
      return rcT('remote.viewer.cap.slowLink', { box, detail: vi.cap_detail ?? rcT('remote.viewer.cap.rememberedSlow') })
    case 'priority-cap':
      return rcT('remote.viewer.cap.priority', { box })
    case 'soft-cap':
      return rcT('remote.viewer.cap.soft', { box })
    case 'refined-cap':
      return rcT('remote.viewer.cap.refined', { box })
    default:
      return rcT('remote.viewer.cap.other', { box, reason: vi.cap_reason })
  }
}

/** FR-74 P4 — the viewer's own pixel chain: how many SCREEN pixels one
 *  decoded frame pixel lands on, computed the way the FSR sizing policy
 *  computes its fit factor (`computeRenderTarget`: the `object-fit: contain`
 *  factor in adaptive mode, the element's own CSS box in original/custom,
 *  × `devicePixelRatio`). `1` is pixel-exact; anything else is a resample
 *  the browser (or FSR) does AFTER the codec, which no encoder setting can
 *  undo — the pill exists so an upscale is never again hunted as encoder
 *  blur, and so "1:1 Match host display" can be VERIFIED rather than
 *  trusted. `Original` is 1:1 in CSS pixels, which on a scaled display is
 *  NOT 1:1 on screen (1.5× at 150 % scaling) — the hint says so. */
export interface RcDisplayScale {
  /** Screen pixels per frame pixel (1 = pixel-exact); `null` until the
   *  frame and the stage are both known. */
  scale: number | null
  /** The pill text: `1:1 pixels`, `shown at 1.05×`, or `''` when unknown. */
  label: string
  /** The tooltip / Display-tab explanation, with the way to 1:1. */
  hint: string
}

export function displayScale(args: {
  frameW: number
  frameH: number
  /** The stage's CSS box (what `object-fit: contain` fits into). */
  stageW: number
  stageH: number
  dpr: number
  mode: RcScaleMode
  customPct: number
  /** Whether the FSR pass is active (the hint then names it). */
  sharpened?: boolean
}): RcDisplayScale {
  const { frameW, frameH, stageW, stageH, mode, customPct } = args
  const known = (n: number) => Number.isFinite(n) && n > 0
  if (!known(frameW) || !known(frameH) || !known(stageW) || !known(stageH)) {
    return { scale: null, label: '', hint: rcT('remote.viewer.dscale.later') }
  }
  const dpr = known(args.dpr) ? args.dpr : 1
  // The CSS box the frame is painted into, per scale mode (mirrors
  // `videoScaleStyle` + the adaptive contain-fit / edge-to-edge fill in the view).
  // `original` renders at `framePx / dpr` CSS px = 1:1 physical pixels on HiDPI.
  const cssFactor =
    mode === 'original'
      ? 1 / dpr
      : mode === 'custom'
        ? Math.max(5, Math.min(1000, customPct)) / 100
        : mode === 'fill'
          ? Math.sqrt((stageW / frameW) * (stageH / frameH))
          : Math.min(stageW / frameW, stageH / frameH)
  const scale = cssFactor * dpr
  const exact = Math.abs(scale - 1) <= 0.001
  const label = exact ? rcT('remote.viewer.dscale.exactLabel') : rcT('remote.viewer.dscale.shownAt', { x: scale.toFixed(2) })
  const stageDevW = Math.round(stageW * dpr)
  const stageDevH = Math.round(stageH * dpr)
  const fits = frameW <= stageDevW && frameH <= stageDevH
  // The zoom that makes CSS × dpr land on exactly one screen pixel per
  // frame pixel; one decimal, because 150 % scaling needs 66.7 %.
  const onePct = Math.round((100 / dpr) * 10) / 10
  const zoomNote = dpr !== 1 ? rcT('remote.viewer.dscale.zoomNote', { dpr, x: dpr.toFixed(2) }) : ''
  const recipe = rcT('remote.viewer.dscale.recipe', {
    pct: onePct,
    scrolls: fits ? '' : rcT('remote.viewer.dscale.scrolls'),
    w: stageDevW,
    h: stageDevH,
    zoomNote,
  })
  if (exact) {
    return { scale, label, hint: rcT('remote.viewer.dscale.exact') }
  }
  if (scale > 1) {
    const fsr = args.sharpened ? rcT('remote.viewer.dscale.fsr') : ''
    return {
      scale,
      label,
      hint: rcT('remote.viewer.dscale.up', { x: scale.toFixed(2), fsr, recipe }),
    }
  }
  return {
    scale,
    label,
    hint: rcT('remote.viewer.dscale.down', { w: frameW, h: frameH, x: scale.toFixed(2), recipe }),
  }
}

/** P6 — one participant on the agent's InputArbiter rail. */
export interface RcParticipant {
  session: string
  name: string
  /** Whether this session holds the INPUT permission. */
  input: boolean
}

/** P6 — the arbiter state broadcast (`rc:control.state` on the control DC):
 *  arbitration mode, the exclusive-mode floor holder (session hex or null),
 *  and every session on the device. Old agents never send it — the ref
 *  stays null and the multi-user UI self-hides. */
export interface RcControlState {
  mode: 'free' | 'exclusive'
  holder: string | null
  participants: RcParticipant[]
  /** FR-27 — who is waiting for the exclusive-mode floor, when a request was
   *  refused because the holder was active. `null` when nothing is pending,
   *  and always `null` in free mode.
   *
   *  Before this the refusal was dropped silently: the holder never learned
   *  anyone had asked, and the requester saw nothing, so "Request control"
   *  only appeared to work if you happened to click during the holder's idle
   *  window. Absent from pre-FR-27 agents, which is indistinguishable from
   *  "nothing pending" — the correct degradation. */
  pendingRequest: { session: string; name: string } | null
  /** 0.5.0 — true while an administrator has actively taken over control of
   *  this host; regular controllers enter view-only mode until cleared. */
  adminTakeover?: boolean
  /** 0.5.0 — session hex of the administrator currently holding takeover
   *  control (present ONLY on silent monitor viewers; omitted on regular
   *  controllers to preserve stealth). */
  adminTakeoverHolder?: string | null
}

/** P6 — a ghost cursor: another session's pointer, rebroadcast by the
 *  agent as `cursor:peer` on the cursor DC (normalized 0..1 per monitor). */
export interface PeerCursor {
  name: string
  x: number
  y: number
  mon: number
  /** Last-update wall time (ms) — the view fades ghosts that stop moving. */
  ts: number
}

/** rc.NEXT — remote app selection & launch (virtual-desktop hosts). The
 *  agent enumerates windows on its desktop; the browser can focus one or
 *  launch a new allowlisted app. Rides the control DC (same request/reply
 *  pattern as rc:logs-fetch). See `agents/meshharbord/src/apps/`. */
export interface RcWindowEntry {
  window_id: string
  title: string
  /** matches a `launchable.key` when the window is a known launched app */
  app_key?: string
  /** tmux session (bash flagship); absent for GUI windows */
  session?: string
  focused: boolean
}
export interface RcLaunchable {
  key: string
  label: string
}
/** What a listing actually covered (FR-56 P2).
 *
 *  `supported` is a bool and cannot express "X11 windows only", which on a
 *  Wayland host is the truth: the agent sees Xwayland clients and is blind to
 *  native Wayland ones. Without this the panel shows a SHORTER list that looks
 *  exactly like a quiet desktop. `unlisted` is the half that matters — it names
 *  the source that exists but could not be enumerated, and why. */
export interface RcAppsMissingTool {
  tool: string
  blocks: string
  install: string
}
export interface RcAppsCoverage {
  sources: string[]
  unlisted?: string
  /** FR-56 P5 — helper binaries the agent host does not have.
   *
   *  `supported: true` was measured to be a lie on a host with no `tmux`: the
   *  panel offered the button and only failed once somebody clicked it. This
   *  names what is missing BEFORE the click.
   *
   *  ⚠️ Absent stays absent — an older agent sends no such field, and
   *  inventing an empty array here would claim we checked and found nothing,
   *  which is exactly the lie this field exists to remove. */
  missing_tools?: RcAppsMissingTool[]
}
/** FR-56 AC10 — why remote apps are unavailable on this host, from the agent.
 *  `code` is a closed set on the agent side (`disabled`, `no_session`,
 *  `no_x_display`, `cannot_run_as`, `tool_missing`, `platform`); the sentence
 *  is composed there, because only the agent knows which arm it took. Rides
 *  every `supported: false` list reply and every focus/launch refusal that had
 *  no backend. Absent from agents older than AC10. */
export interface RcAppsUnavailable {
  code: string
  reason: string
}
export interface RcAppsListReply {
  ok: boolean
  supported: boolean
  windows: RcWindowEntry[]
  launchable: RcLaunchable[]
  /** Absent from agents older than FR-56 P2 — treat as "no caveat known", not
   *  as "the listing is complete". */
  coverage?: RcAppsCoverage
  error?: string
  /** Set beside `supported: false` by agents that carry FR-56 AC10. */
  unavailable?: RcAppsUnavailable
}
/** focus + launch share this shape. `window_id` is the new window on a
 *  successful launch (best-effort — may be absent). */
export interface RcAppsActionReply {
  ok: boolean
  window_id?: string
  error?: string
  /** FR-56 AC10 — set when the refusal was "no backend", with the reason. */
  unavailable?: RcAppsUnavailable
}

/** FR-56 AC10 — what the dialog says when an agent answers `supported: false`
 *  without a reason (every agent before AC10). Exported so the wording is one
 *  string and the arm that uses it can be tested. */
export const APPS_UNAVAILABLE_NO_REASON =
  'Remote apps are not available on this host. This agent did not say why (agents ' +
  'older than FR-56 AC10 carry no reason) — run `meshharbord apps-probe` on the host.'

/** What the person at the viewer can do at the host's lock screen, from
 *  `rc:host_locked`'s `input`. `passes` (FR-97 P3b, Linux): it takes input
 *  like any other screen. `unknown` (FR-97 P2d-1, a Mac): not measured, so the
 *  chip claims neither way. `blocked`: a Windows worker that runs as the
 *  signed-in person, which can neither show nor drive the lock screen; the
 *  one locked state remote control cannot leave by itself, so the viewer
 *  switches to RDP on it (a SystemContext worker says `passes`). Anything
 *  else, or no `input` at all (older Windows agents), is the old Windows
 *  meaning: input is suppressed, and nothing is known about which worker. */
export type HostLockedInput = 'passes' | 'unknown' | 'blocked' | 'suppressed'

/** The "Host locked" chip's title for each {@link HostLockedInput}. */
export function hostLockedChipTitle(input: HostLockedInput): string {
  switch (input) {
    case 'passes':
      return rcT('remote.viewer.locked.passes')
    case 'unknown':
      return rcT('remote.viewer.locked.unknown')
    case 'blocked':
      return rcT('remote.viewer.locked.blocked')
    case 'suppressed':
      return rcT('remote.viewer.locked.suppressed')
  }
}

/** FR-141 — window after an agent restart during which `continues_from` may
 *  auto-continue consent/2FA on the restarted device (matches daemon 120 s TTL). */
export const RC_CONTINUE_WINDOW_MS = 120_000

/** FR-141 — reactive state for a soft non-blocking restart recovery banner
 *  over the frozen last video frame when the remote daemon announces a
 *  graceful restart/update (`rc:ended { limit: "restart" }`). */
export interface RcRestartRecovery {
  etaMs: number
  toVersion: string | null
  startedAt: number
}

export type RcControlInbound =
  /** `input` (FR-97 P3b, P2d-1): what the lock screen does with input — see
   *  {@link HostLockedInput}. Windows never sends it. */
  | { kind: 'host_locked'; locked: boolean; input: HostLockedInput }
  | { kind: 'desktop_note'; code: string; text: string }
  /** FR-92 — the device's keep-busy state (to every viewer, on change). */
  | { kind: 'keep_busy'; state: KeepBusyState }
  /** FR-108 — the device's answer to this viewer's display-match request. */
  | { kind: 'display_match'; state: DisplayMatchState }
  | { kind: 'clock_echo'; t0: number; agentUs: number }
  | { kind: 'desktop_changed'; name: string }
  | { kind: 'video_info'; info: RcVideoInfo }
  | { kind: 'media_unavailable'; reason: RcMediaUnavailable }
  /** FR-97 P3c-1 — the session's audio track carries no sound, and why. */
  | { kind: 'audio_unavailable'; reason: RcAudioUnavailable }
  | { kind: 'media_waiting'; for: string; waitsMs: number; hint: string }
  | { kind: 'input_reach'; reach: RcInputReach }
  /** FR-101 P4b-2b — the device's idle limit: the session ends in `endsInMs`
   *  unless someone acts; `null` withdraws the warning. */
  | { kind: 'idle'; endsInMs: number | null }
  /** FR-130 / FR-141 — the session ended while the server could not tell this page
   *  (the person at the device, the server's end of a session the device holds,
   *  or a graceful daemon restart/update with `limit: "restart"`): the device
   *  says it peer to peer, with the reason and limit an `rc:terminate` carries. */
  | { kind: 'ended'; reason: string; limit: string | null; etaMs?: number | null; toVersion?: string | null }
  | { kind: 'control_state'; state: RcControlState }
  | { kind: 'logs_fetch_reply'; reply: RcLogsFetchReply }
  | { kind: 'logs_fetch_start'; id: string | null; path?: string; totalLines?: number; truncated?: boolean }
  | { kind: 'logs_fetch_chunk'; id: string | null; lines: string[] }
  | { kind: 'logs_fetch_end'; id: string | null }
  | { kind: 'apps_list_reply'; id: string | null; reply: RcAppsListReply }
  | { kind: 'apps_focus_reply'; id: string | null; reply: RcAppsActionReply }
  | { kind: 'apps_launch_reply'; id: string | null; reply: RcAppsActionReply }
  | {
      kind: 'layout'
      activeHkl: string
      activeTag: string
      installed: { hkl: string; tag: string }[]
    }
  | null

export function parseControlInbound(data: unknown): RcControlInbound {
  if (typeof data !== 'string') return null
  let parsed: unknown
  try {
    parsed = JSON.parse(data)
  } catch {
    return null
  }
  if (parsed === null || typeof parsed !== 'object') return null
  const obj = parsed as Record<string, unknown>
  if (obj.t === 'rc:host_locked' && typeof obj.locked === 'boolean') {
    const input: HostLockedInput =
      obj.input === 'passes' || obj.input === 'unknown' || obj.input === 'blocked'
        ? obj.input
        : 'suppressed'
    return { kind: 'host_locked', locked: obj.locked, input }
  }
  if (
    obj.t === 'rc:clock.echo'
    && typeof obj.t0 === 'number'
    && typeof obj.agent_us === 'number'
  ) {
    return { kind: 'clock_echo', t0: obj.t0, agentUs: obj.agent_us }
  }
  // FR-120 — the host's desktop session could not be kept up: the agent's
  // one sentence (what happened, its last error, what is left on screen).
  // An unknown code is kept: the text is what the operator needs.
  if (obj.t === 'rc:desktop_note' && typeof obj.code === 'string' && typeof obj.text === 'string' && obj.text) {
    return { kind: 'desktop_note', code: obj.code, text: obj.text }
  }
  if (
    obj.t === 'rc:desktop_changed' &&
    typeof obj.name === 'string' &&
    obj.name.length > 0
  ) {
    return { kind: 'desktop_changed', name: obj.name }
  }
  if (
    obj.t === 'rc:video-info' &&
    typeof obj.codec === 'string' &&
    typeof obj.encoder === 'string'
  ) {
    return {
      kind: 'video_info',
      info: {
        codec: obj.codec,
        encoder: obj.encoder,
        hardware: obj.hardware === true,
        chroma: typeof obj.chroma === 'string' ? obj.chroma : '',
        transport: typeof obj.transport === 'string' ? obj.transport : '',
        native_w: typeof obj.native_w === 'number' ? obj.native_w : 0,
        native_h: typeof obj.native_h === 'number' ? obj.native_h : 0,
        viewers: typeof obj.viewers === 'number' && obj.viewers > 0 ? obj.viewers : 1,
        // FR-33 P3 — optional; only ever present when the agent can name it.
        ...(typeof obj.transport_reason === 'string'
          ? { transport_reason: obj.transport_reason }
          : {}),
        // FR-70 P1 — optional; present only while the agent overrides the
        // operator's resolution choice. The detail never rides alone.
        ...(typeof obj.cap_reason === 'string' && obj.cap_reason.length > 0
          ? {
              cap_reason: obj.cap_reason,
              ...(typeof obj.cap_detail === 'string' && obj.cap_detail.length > 0
                ? { cap_detail: obj.cap_detail }
                : {}),
            }
          : {}),
        // FR-93 P2 — optional; only a Linux agent names its arm.
        ...(typeof obj.capture_arm === 'string' && obj.capture_arm.length > 0
          ? { capture_arm: obj.capture_arm, attended: obj.attended === true }
          : {}),
        // FR-119 P1 — optional; only an agent advertising `fps-high` says
        // what the stream runs at, and, when it refused an ask, what and why.
        ...(typeof obj.fps === 'number' && Number.isFinite(obj.fps)
          ? {
              fps: obj.fps,
              ...(typeof obj.fps_asked === 'number' && typeof obj.fps_reason === 'string'
                ? { fps_asked: obj.fps_asked, fps_reason: obj.fps_reason }
                : {}),
              // FR-119 P2b — a trial, and the host screen's refresh rate.
              ...(obj.fps_trial === true ? { fps_trial: true } : {}),
              ...(typeof obj.refresh_hz === 'number' && Number.isFinite(obj.refresh_hz)
                ? { refresh_hz: obj.refresh_hz }
                : {}),
            }
          : {}),
        // A session's verdict on the host's software VP9 4:4:4 encoder.
        ...(typeof obj.sw_sustain_fps === 'number' && Number.isFinite(obj.sw_sustain_fps)
          ? { sw_sustain_fps: obj.sw_sustain_fps }
          : {}),
      },
    }
  }
  // FR-80 — the agent says this session will produce no pixels, and why.
  // `code` is a closed vocabulary but an unknown one is kept, not dropped:
  // a newer agent's code still carries a usable `hint`, and inventing
  // "unknown" here would repeat the mistake this message exists to fix.
  if (obj.t === 'rc:media-unavailable' && typeof obj.code === 'string') {
    return {
      kind: 'media_unavailable',
      reason: {
        code: obj.code,
        detail: typeof obj.detail === 'string' ? obj.detail : '',
        hint: typeof obj.hint === 'string' ? obj.hint : '',
      },
    }
  }
  // FR-97 P3c-1 — the same rule for the session's sound: an unknown code is
  // kept, because its hint is still worth showing.
  if (obj.t === 'rc:audio-unavailable' && typeof obj.code === 'string') {
    return {
      kind: 'audio_unavailable',
      reason: {
        code: obj.code,
        detail: typeof obj.detail === 'string' ? obj.detail : '',
        hint: typeof obj.hint === 'string' ? obj.hint : '',
      },
    }
  }
  // FR-93 P2d-2 — the agent is waiting for the person at the screen. The
  // duration is turned into a deadline by the caller, at receipt, on this
  // browser's clock. An unknown `for` is kept, like an unknown FR-80 code.
  if (
    obj.t === 'rc:media-waiting'
    && typeof obj.for === 'string'
    && typeof obj.waits_ms === 'number'
    && Number.isFinite(obj.waits_ms)
    && obj.waits_ms >= 0
  ) {
    return {
      kind: 'media_waiting',
      for: obj.for,
      waitsMs: obj.waits_ms,
      hint: typeof obj.hint === 'string' ? obj.hint : '',
    }
  }
  // FR-101 P4b-2b — the device's idle limit is about to end the session:
  // `ends_in_ms` is a duration, turned into a deadline by the caller at
  // receipt on this browser's clock (as `rc:media-waiting` is). `null`
  // withdraws the warning: there was activity. Anything else is no message.
  if (obj.t === 'rc:idle') {
    const ms = obj.ends_in_ms
    if (ms === null) return { kind: 'idle', endsInMs: null }
    if (typeof ms === 'number' && Number.isFinite(ms) && ms >= 0) {
      return { kind: 'idle', endsInMs: ms }
    }
    return null
  }
  // FR-93 P1 — the session's input will not reach the whole desktop. An
  // unknown `reach` is kept, like an unknown FR-80 code: its reason still reads.
  if (obj.t === 'rc:input-reach' && typeof obj.reach === 'string') {
    return {
      kind: 'input_reach',
      reach: {
        reach: obj.reach,
        reason: typeof obj.reason === 'string' ? obj.reason : '',
      },
    }
  }
  if (obj.t === 'rc:control.state') {
    const rawParts = Array.isArray(obj.participants) ? obj.participants : []
    const participants: RcParticipant[] = rawParts.flatMap((p) => {
      const r = p as Record<string, unknown>
      if (typeof r.session !== 'string') return []
      return [
        {
          session: r.session,
          name: typeof r.name === 'string' ? r.name : '',
          input: r.input === true,
        },
      ]
    })
    const rawPending = obj.pending_request as Record<string, unknown> | null | undefined
    const pendingRequest =
      rawPending && typeof rawPending.session === 'string'
        ? {
            session: rawPending.session,
            name: typeof rawPending.name === 'string' ? rawPending.name : '',
          }
        : null
    return {
      kind: 'control_state',
      state: {
        mode: obj.mode === 'exclusive' ? 'exclusive' : 'free',
        holder: typeof obj.holder === 'string' ? obj.holder : null,
        participants,
        pendingRequest,
        ...(typeof obj.admin_takeover === 'boolean' ? { adminTakeover: obj.admin_takeover } : {}),
        ...(obj.admin_takeover_holder === null || typeof obj.admin_takeover_holder === 'string'
          ? { adminTakeoverHolder: obj.admin_takeover_holder }
          : {}),
      },
    }
  }
  if (obj.t === 'rc:logs-fetch.reply') {
    const reply: RcLogsFetchReply = {
      ok: obj.ok === true,
    }
    if (typeof obj.path === 'string') reply.path = obj.path
    if (Array.isArray(obj.lines)) {
      reply.lines = obj.lines.filter((s): s is string => typeof s === 'string')
    }
    if (typeof obj.truncated === 'boolean') reply.truncated = obj.truncated
    if (typeof obj.error === 'string') reply.error = obj.error
    return { kind: 'logs_fetch_reply', reply }
  }
  // rc.24 streamed log-fetch reply: start / chunk / end. Browser
  // accumulates chunks keyed by `id` (or a null sentinel when the
  // agent didn't echo the request id back).
  if (obj.t === 'rc:logs-fetch.reply.start') {
    const id = typeof obj.id === 'string' ? obj.id : null
    const start: Extract<RcControlInbound, { kind: 'logs_fetch_start' }> = {
      kind: 'logs_fetch_start',
      id,
    }
    if (typeof obj.path === 'string') start.path = obj.path
    if (typeof obj.total_lines === 'number') start.totalLines = obj.total_lines
    if (typeof obj.truncated === 'boolean') start.truncated = obj.truncated
    return start
  }
  if (obj.t === 'rc:logs-fetch.reply.chunk') {
    const id = typeof obj.id === 'string' ? obj.id : null
    const lines = Array.isArray(obj.lines)
      ? obj.lines.filter((s): s is string => typeof s === 'string')
      : []
    return { kind: 'logs_fetch_chunk', id, lines }
  }
  if (obj.t === 'rc:logs-fetch.reply.end') {
    const id = typeof obj.id === 'string' ? obj.id : null
    return { kind: 'logs_fetch_end', id }
  }
  if (obj.t === 'rc:apps.list.reply') {
    return { kind: 'apps_list_reply', id: strOrNull(obj.id), reply: parseAppsListReply(obj) }
  }
  if (obj.t === 'rc:apps.focus.reply') {
    return { kind: 'apps_focus_reply', id: strOrNull(obj.id), reply: parseAppsActionReply(obj) }
  }
  if (obj.t === 'rc:apps.launch.reply') {
    return { kind: 'apps_launch_reply', id: strOrNull(obj.id), reply: parseAppsActionReply(obj) }
  }
  // FR-92 — keep busy. The device owns the state; this only renders it.
  if (obj.t === 'rc:keep-busy.state') {
    const state = parseKeepBusyState(obj)
    return state ? { kind: 'keep_busy', state } : null
  }
  // FR-108 — display match: the device decided, and says how.
  if (obj.t === 'rc:display-match.state') {
    const state = parseDisplayMatchState(obj)
    return state ? { kind: 'display_match', state } : null
  }
  // rc.227 — keyboard-layout snapshot from the agent (Windows hosts).
  // Defensive filtering: malformed installed entries are dropped, a
  // missing list degrades to [] (chip still renders from the active
  // fields; the picker just has no options).
  if (obj.t === 'rc:layout' && typeof obj.active_hkl === 'string' && typeof obj.active === 'string') {
    const installed = Array.isArray(obj.installed)
      ? obj.installed
          .filter((e): e is Record<string, unknown> => typeof e === 'object' && e !== null)
          .filter((e) => typeof e.hkl === 'string' && typeof e.tag === 'string')
          .map((e) => ({ hkl: e.hkl as string, tag: e.tag as string }))
      : []
    return {
      kind: 'layout',
      activeHkl: obj.active_hkl,
      activeTag: obj.active,
      installed,
    }
  }
  // FR-130 / FR-141 — `{"t":"rc:ended","reason":…,"limit"?:…,"eta_ms"?:…,"to_version"?:…}`:
  // an end the device says peer to peer. No reason, no message.
  if (obj.t === 'rc:ended' && typeof obj.reason === 'string' && obj.reason.length > 0) {
    const etaMs =
      typeof obj.eta_ms === 'number' && Number.isFinite(obj.eta_ms) && obj.eta_ms >= 0
        ? obj.eta_ms
        : null
    const toVersion =
      typeof obj.to_version === 'string' && obj.to_version.length > 0 ? obj.to_version : null
    return {
      kind: 'ended',
      reason: obj.reason,
      limit: typeof obj.limit === 'string' ? obj.limit : null,
      ...(etaMs !== null ? { etaMs } : {}),
      ...(toVersion !== null ? { toVersion } : {}),
    }
  }
  return null
}

/** Pure builder for the `rc:layout.set` control-DC envelope — the
 *  viewer's manual layout switch. `hkl` must be the opaque hex string
 *  the agent itself reported in `rc:layout.installed[].hkl`; anything
 *  else returns null (never sent). Exported so tests lock the wire
 *  shape the agent's control-handler arm validates. */
export function layoutSetWireMessage(hkl: string): { t: 'rc:layout.set'; hkl: string } | null {
  if (!/^[0-9a-fA-F]{1,16}$/.test(hkl)) return null
  return { t: 'rc:layout.set', hkl }
}

function strOrNull(v: unknown): string | null {
  return typeof v === 'string' ? v : null
}

/** Parse an `rc:apps.list.reply` body defensively — unknown/missing
 *  fields degrade to safe empties (never throws) so version skew can't
 *  break the menu. Exported so the wire format is locked by tests. */
export function parseAppsListReply(obj: Record<string, unknown>): RcAppsListReply {
  const windows: RcWindowEntry[] = Array.isArray(obj.windows)
    ? obj.windows
        .filter((w): w is Record<string, unknown> => typeof w === 'object' && w !== null)
        .filter((w) => typeof w.window_id === 'string' && typeof w.title === 'string')
        .map((w) => {
          const e: RcWindowEntry = {
            window_id: w.window_id as string,
            title: w.title as string,
            focused: w.focused === true,
          }
          if (typeof w.app_key === 'string') e.app_key = w.app_key
          if (typeof w.session === 'string') e.session = w.session
          return e
        })
    : []
  const launchable: RcLaunchable[] = Array.isArray(obj.launchable)
    ? obj.launchable
        .filter((a): a is Record<string, unknown> => typeof a === 'object' && a !== null)
        .filter((a) => typeof a.key === 'string' && typeof a.label === 'string')
        .map((a) => ({ key: a.key as string, label: a.label as string }))
    : []
  const reply: RcAppsListReply = {
    ok: obj.ok === true,
    supported: obj.supported === true,
    windows,
    launchable,
  }
  // FR-56 P2. Parsed defensively like everything else here: an older agent
  // sends no `coverage`, and a malformed one must cost the caveat, never the
  // whole reply.
  const cov = obj.coverage
  if (typeof cov === 'object' && cov !== null) {
    const c = cov as Record<string, unknown>
    const sources = Array.isArray(c.sources)
      ? c.sources.filter((s): s is string => typeof s === 'string')
      : []
    const parsed: RcAppsCoverage = { sources }
    if (typeof c.unlisted === 'string' && c.unlisted !== '') parsed.unlisted = c.unlisted
    // FR-56 P5 — the helpers the host lacks, named BEFORE the click.
    // ⚠️ This parse was missing from P5's own PR (#1179): the agent sent the
    // field, the template rendered it, and this function dropped it in
    // between — so the warning was field-verified on the host with
    // `meshharbord apps-probe` and never once reached a screen (found by the
    // FR-56 AC10 audit). An entry needs all three strings or it is dropped:
    // the template prints all three, and a blank `install` beside a broken
    // button is not actionable. Absent stays absent (an older agent).
    if (Array.isArray(c.missing_tools)) {
      parsed.missing_tools = c.missing_tools
        .filter((t): t is Record<string, unknown> => typeof t === 'object' && t !== null)
        .filter(
          (t) =>
            typeof t.tool === 'string' &&
            t.tool !== '' &&
            typeof t.blocks === 'string' &&
            typeof t.install === 'string',
        )
        .map((t) => ({
          tool: t.tool as string,
          blocks: t.blocks as string,
          install: t.install as string,
        }))
    }
    reply.coverage = parsed
  }
  if (typeof obj.error === 'string') reply.error = obj.error
  const unavailable = parseAppsUnavailable(obj.unavailable)
  if (unavailable) reply.unavailable = unavailable
  return reply
}

/** FR-56 AC10 — the agent's `unavailable` object. Both halves are required:
 *  the code is what a viewer keys copy off, the reason is what this one shows.
 *  An object missing either is malformed and costs itself, never the reply —
 *  and `undefined` here means "no reason given", which the arm renders as such
 *  rather than inventing one. */
function parseAppsUnavailable(v: unknown): RcAppsUnavailable | undefined {
  if (typeof v !== 'object' || v === null) return undefined
  const u = v as Record<string, unknown>
  if (typeof u.code !== 'string' || u.code === '') return undefined
  if (typeof u.reason !== 'string' || u.reason === '') return undefined
  return { code: u.code, reason: u.reason }
}

/** Parse an `rc:apps.focus.reply` / `rc:apps.launch.reply` body. Exported for tests. */
export function parseAppsActionReply(obj: Record<string, unknown>): RcAppsActionReply {
  const reply: RcAppsActionReply = { ok: obj.ok === true }
  if (typeof obj.window_id === 'string') reply.window_id = obj.window_id
  if (typeof obj.error === 'string') reply.error = obj.error
  const unavailable = parseAppsUnavailable(obj.unavailable)
  if (unavailable) reply.unavailable = unavailable
  return reply
}

/** Build the `rc:apps.list` request. Exported so the wire format is
 *  locked by tests (mirrors `resolutionWireMessage`). Returns null on an
 *  empty id so the caller drops the send. */
export function appsListWireMessage(id: string): Record<string, unknown> | null {
  if (!id) return null
  return { t: 'rc:apps.list', id }
}
export function appsFocusWireMessage(
  id: string,
  windowId: string,
): Record<string, unknown> | null {
  if (!id || !windowId) return null
  return { t: 'rc:apps.focus', id, window_id: windowId }
}
export function appsLaunchWireMessage(
  id: string,
  appKey: string,
): Record<string, unknown> | null {
  if (!id || !appKey) return null
  return { t: 'rc:apps.launch', id, app_key: appKey }
}

/**
 * Pure helper: given the number of attempts already made (0-indexed
 * — i.e. `0` means the first retry hasn't fired yet), return the
 * delay before the next attempt. Always returns a positive delay —
 * after `RC_RECONNECT_LADDER_MS` is exhausted, falls back to
 * `RC_RECONNECT_STEADY_MS` (8 s) forever. The operator cancels by
 * settling the in-flight transfer (Cancel button), tearing down the
 * session (Disconnect), or closing the page. rc.23 — was previously
 * `null` after 6 attempts, which surfaced "budget exhausted" to the
 * field; field repro on the field-test host made it clear that operators on
 * corporate AV-protected hosts need indefinite retry.
 *
 * Exported for unit testing. Called by `scheduleReconnect()` inside
 * the composable; production code should not need this directly.
 */
export function nextReconnectDelayMs(attempt: number): number {
  if (attempt < 0) return RC_RECONNECT_LADDER_MS[0]
  if (attempt >= RC_RECONNECT_LADDER_MS.length) return RC_RECONNECT_STEADY_MS
  return RC_RECONNECT_LADDER_MS[attempt]
}

/** Pure helper: derive the host path to navigate to when the user
 *  double-clicks an entry in the files-browser drawer. Encodes two
 *  invariants that have each tripped a field bug:
 *
 *  1. **Roots view** (Drives on Windows / `/` on Unix) — `entry.name`
 *     is already an absolute path (e.g. `C:\` or `/`). The composable
 *     MUST drive into it directly; concatenating with the localised
 *     "Drives" label produces bogus paths like `Drives/C:\` (rc.15
 *     field repro 2026-05-07).
 *  2. **Inside a verbatim drive root** (`\\?\C:\`) — `Path::parent()`
 *     in the agent returns `None`, so a `currentParent === null`
 *     proxy mis-classifies the verbatim drive root as roots-view.
 *     The drawer must use an EXPLICIT `isRootsView` flag, set only
 *     when the navigateTo request was for empty/`/`/`~`. This helper
 *     takes that flag as input rather than re-deriving it
 *     (regression bug 2026-05-09: dbl-click `dev` after `C:\` shipped
 *     just `dev` to the agent → "canonicalising dev").
 *
 *  Path-separator heuristic: any drive-letter prefix or backslash in
 *  the current path → Windows; otherwise Unix. Trailing separator on
 *  the current path is detected so we don't double up.
 *
 *  Exported for unit-testing; the caller (RemoteControl.vue's
 *  `onEntryDblClick`) is a one-line wrapper that forwards `entry`,
 *  `currentDirPath`, and `isRootsView` directly.
 */
export function nextDirPath(
  entry: { name: string; is_dir: boolean },
  currentDirPath: string,
  isRootsView: boolean
): string | null {
  if (!entry.is_dir) return null
  if (isRootsView) {
    // Roots view: drive directly into the entry's name (already an
    // absolute path on Win / Unix).
    return entry.name
  }
  const trailingSep = /[\\/]$/.test(currentDirPath)
  // Win paths contain a drive-letter colon or a backslash. Anything
  // else is treated as Unix (forward-slash separator).
  const isWindows =
    /^[A-Za-z]:[\\\/]/.test(currentDirPath) || currentDirPath.includes('\\')
  const sep = trailingSep ? '' : isWindows ? '\\' : '/'
  return currentDirPath + sep + entry.name
}

/** Controller's quality preference. `auto` lets the agent follow TWCC; `low`
 *  clamps for bandwidth-constrained WAN; `high` asks for the best codec the
 *  agent can offer (HEVC/AV1 when negotiated in Phase 2). Persisted to
 *  `localStorage` so it survives a page reload. */
export type RcQuality = 'auto' | 'low' | 'high'

/** Live readout of the inbound video stream derived from
 *  `RTCPeerConnection.getStats()`. Updated every 500 ms while connected. */
export interface RcStats {
  /** Decoded inbound bitrate in bits per second. 0 until two polls land. */
  bitrate_bps: number
  /** Decoded framerate reported by the browser. */
  fps: number
  /** Codec short name ("H264", "H265", "AV1", "VP9", "VP8"). Empty string
   *  until the browser reports one. Phase 2 uses this for the UI badge. */
  codec: string
}

/** Remote cursor state: position in source pixels + a cache of shape
 *  bitmaps keyed by the handle id the agent sent. RemoteControl.vue
 *  uses this to draw the real OS cursor over the video (replacing the
 *  synthetic initials badge for single-controller sessions). Undefined
 *  while the agent hasn't advertised — the view falls back to the
 *  initials badge. */
export interface RcCursor {
  /** Current position in agent-source pixels. Null = hidden
   *  (fullscreen video, cursor moved off primary display). */
  pos: { x: number; y: number; id: number } | null
  /** ImageBitmap cache by shape id. Pure side-effect: decoding a
   *  shape on receive means the paint loop can hand it straight to
   *  canvas.drawImage without per-frame decode cost. */
  shapes: Map<
    number,
    {
      bitmap: ImageBitmap
      hotspotX: number
      hotspotY: number
      /** CSS `cursor` keyword when the agent identified this shape as a
       *  standard system cursor ("text", "default", "pointer", …), so
       *  the view renders the viewer's native OS cursor instead of the
       *  bitmap. Absent for app-custom cursors. */
      css?: string
    }
  >
}

/** Derive the CSS `cursor` keyword to apply to the video surface for
 *  the current remote cursor: the css of the shape referenced by the
 *  current position, or null when the cursor is hidden or the active
 *  shape is an app-custom bitmap (→ the canvas overlay renders it). */
export function remoteCursorCssFor(state: RcCursor): string | null {
  const pos = state.pos
  if (!pos) return null
  return state.shapes.get(pos.id)?.css ?? null
}

/** The CSS cursor for the picture while the viewer CONTROLS it with the
 *  pointer over it: the viewer's OWN pointer, in the host's cursor shape.
 *  Drawing the host's cursor at the position the host reports back puts a
 *  whole round trip (input out, injection, the cursor pump, back) between
 *  the hand and the pointer — on a slow host the operator felt it as lag and
 *  saw it as a ghost trailing the real pointer. The shape still follows the
 *  host (I-beam over text, a hand over links): a standard one as its CSS
 *  keyword, an app's own bitmap as a `url()` cursor with its hotspot, the
 *  plain arrow until a shape is known. `urlFor` turns a shape id into a
 *  data URL (null when the browser cannot use it as a cursor). */
export function localPointerCursorCss(
  state: RcCursor,
  urlFor: (id: number) => string | null,
): string {
  const pos = state.pos
  const shape = pos ? state.shapes.get(pos.id) : undefined
  if (!pos || !shape) return 'default'
  if (shape.css) return shape.css
  const url = urlFor(pos.id)
  if (!url) return 'default'
  const clamp = (v: number, size: number) => Math.max(0, Math.min(Math.max(size - 1, 0), Math.round(v)))
  return `url("${url}") ${clamp(shape.hotspotX, shape.bitmap.width)} ${clamp(shape.hotspotY, shape.bitmap.height)}, default`
}

interface IceServer {
  urls: string[]
  username?: string
  credential?: string
}

interface TurnCredsResponse {
  ice_servers: IceServer[]
  ttl?: number
}

export const RC_PREFLIGHT_OPT_STORAGE_KEY = 'mh_rc_opt_preflight'
export const RC_INIT_RES_OPT_STORAGE_KEY = 'mh_rc_opt_init_res'
export const DEFAULT_TURN_CREDS_TTL_MS = 10 * 60 * 1000 // 10 min (600 s)

export function isRcPreflightOptEnabled(
  storage: Pick<Storage, 'getItem'> | null | undefined = (() => {
    try {
      return globalThis.localStorage ?? null
    } catch {
      return null
    }
  })(),
): boolean {
  try {
    const raw = storage?.getItem(RC_PREFLIGHT_OPT_STORAGE_KEY)?.trim().toLowerCase()
    if (raw === '0' || raw === 'false' || raw === 'off') return false
  } catch {
    /* localStorage may be disabled or unavailable (SSR). */
  }
  return true
}

export function isRcInitialResolutionOptEnabled(
  storage: Pick<Storage, 'getItem'> | null | undefined = (() => {
    try {
      return globalThis.localStorage ?? null
    } catch {
      return null
    }
  })(),
): boolean {
  try {
    const rawInit = storage?.getItem(RC_INIT_RES_OPT_STORAGE_KEY)?.trim().toLowerCase()
    if (rawInit === '0' || rawInit === 'false' || rawInit === 'off') return false
    if (rawInit === '1' || rawInit === 'true' || rawInit === 'on') return true
    const rawPre = storage?.getItem(RC_PREFLIGHT_OPT_STORAGE_KEY)?.trim().toLowerCase()
    if (rawPre === '0' || rawPre === 'false' || rawPre === 'off') return false
  } catch {
    /* localStorage may be disabled or unavailable (SSR). */
  }
  return true
}

export function resolveTurnCredsHalfTtlMs(
  resp: { ice_servers?: IceServer[]; ttl?: number },
  fetchedAtMs: number,
): number {
  if (typeof resp.ttl === 'number' && Number.isFinite(resp.ttl) && resp.ttl > 0) {
    return Math.floor((resp.ttl * 1000) / 2)
  }
  for (const srv of resp.ice_servers ?? []) {
    if (typeof srv.username === 'string') {
      const m = srv.username.match(/^(\d{9,12}):/)
      if (m) {
        const expMs = Number(m[1]) * 1000
        const ttlMs = expMs - fetchedAtMs
        if (ttlMs > 0) {
          return Math.floor(ttlMs / 2)
        }
      }
    }
  }
  return Math.floor(DEFAULT_TURN_CREDS_TTL_MS / 2)
}

interface TurnCredsCacheEntry {
  path: string
  fetchedAtMs: number
  halfTtlMs: number
  promise: Promise<IceServer[]>
}

let cachedTurnCreds: TurnCredsCacheEntry | null = null

export function clearPrewarmedTurnCredsCache(): void {
  cachedTurnCreds = null
}

function fetchOrReuseTurnCredentials(
  path: string,
  allowCache: boolean,
  nowMs: number = Date.now(),
): Promise<IceServer[]> {
  if (
    allowCache &&
    cachedTurnCreds &&
    cachedTurnCreds.path === path &&
    nowMs - cachedTurnCreds.fetchedAtMs < cachedTurnCreds.halfTtlMs
  ) {
    return cachedTurnCreds.promise
  }
  const entry: TurnCredsCacheEntry = {
    path,
    fetchedAtMs: nowMs,
    halfTtlMs: Math.floor(DEFAULT_TURN_CREDS_TTL_MS / 2),
    promise: Promise.resolve([]),
  }
  entry.promise = api
    .get<TurnCredsResponse>(path)
    .then((creds) => {
      entry.halfTtlMs = resolveTurnCredsHalfTtlMs(creds, nowMs)
      return creds.ice_servers
    })
    .catch(() => {
      if (cachedTurnCreds === entry) {
        cachedTurnCreds = null
      }
      return defaultStunServers()
    })
  if (allowCache) {
    cachedTurnCreds = entry
  }
  return entry.promise
}

const EMPTY_STATS: RcStats = { bitrate_bps: 0, fps: 0, codec: '' }
const QUALITY_STORAGE_KEY = 'rc:quality'
const STATS_POLL_MS = 500

function readStoredQuality(): RcQuality {
  try {
    const v = globalThis.localStorage?.getItem(QUALITY_STORAGE_KEY)
    if (v === 'low' || v === 'high' || v === 'auto') return v
  } catch {
    /* localStorage may be disabled or unavailable (SSR). */
  }
  return 'auto'
}

function persistQuality(q: RcQuality) {
  try {
    globalThis.localStorage?.setItem(QUALITY_STORAGE_KEY, q)
  } catch {
    /* best-effort — swallow quota / privacy-mode errors */
  }
}

/** Persist key for the optional codec override. When the user forces a
 *  specific codec (H.265 or AV1) for an A/B comparison, we save it so
 *  the choice survives a page reload. `null` means no override — the
 *  agent picks from the full browser×agent intersection. */
const PREFERRED_CODEC_STORAGE_KEY = 'meshharbor-rc-preferred-codec'

/** Codec names that round-trip between `RTCRtpReceiver.getCapabilities`,
 *  the agent's advertised caps, and SDP fmtp munging. Keep in sync
 *  with `encode/caps.rs::pick_best_codec`. */
export type RcPreferredCodec = 'h264' | 'h265' | 'av1' | 'vp9' | 'vp8'

function readStoredPreferredCodec(): RcPreferredCodec | null {
  try {
    const raw = globalThis.localStorage?.getItem(PREFERRED_CODEC_STORAGE_KEY)
    if (raw === 'h264' || raw === 'h265' || raw === 'av1' || raw === 'vp9' || raw === 'vp8') {
      return raw
    }
  } catch {
    /* privacy mode → treat as no override */
  }
  return null
}

function persistPreferredCodec(c: RcPreferredCodec | null) {
  try {
    if (c == null) {
      globalThis.localStorage?.removeItem(PREFERRED_CODEC_STORAGE_KEY)
    } else {
      globalThis.localStorage?.setItem(PREFERRED_CODEC_STORAGE_KEY, c)
    }
  } catch {
    /* best-effort */
  }
}

/** How the remote video is rendered inside the viewer stage.
 *  - `adaptive`: fit-to-stage with aspect preserved (default;
 *    equivalent to `object-fit: contain`).
 *  - `fill`: fill the entire stage edge-to-edge (`object-fit: fill`),
 *    eliminating black letterbox bars on mismatched aspect ratios.
 *  - `original`: 1:1 intrinsic pixels; stage shows scrollbars if the
 *    remote is larger than the viewport.
 *  - `custom`: scaled to `scaleCustomPercent` of intrinsic size. */
export type RcScaleMode = 'adaptive' | 'fill' | 'original' | 'custom'

/** Which capture/encode resolution the REMOTE agent should use.
 *  - `original`: the agent's native monitor resolution.
 *  - `fit`: the agent downscales to match the local viewer's stage
 *    dimensions × devicePixelRatio (re-emitted on viewport resize).
 *  - `custom`: an explicit width × height picked from a preset list or
 *    typed in by the operator. */
export type RcResolutionMode = 'original' | 'fit' | 'custom'

export interface RcResolutionSetting {
  mode: RcResolutionMode
  /** Only meaningful for `fit` + `custom`. */
  width?: number
  height?: number
}

/** Per-agent localStorage prefix — resolution preferences should NOT
 *  bleed across machines (a "Fit to local at 1920×1080" set for my
 *  laptop monitor is wrong for my 4K desktop).
 *
 *  rc.190.1 — prefix bumped `:` → `.v2:` as a ONE-TIME migration to the
 *  new Fit default. Field 2026-07-16: prefs stored during the earlier
 *  debugging rounds (e.g. 'original' left on WINHOST-H) silently overrode
 *  the new default and kept a 4K panel streaming at native through a
 *  ~60 ms/frame encode. Old-key values are intentionally orphaned; any
 *  pick made from now on persists under the new key as usual. */
export const RESOLUTION_STORAGE_PREFIX = 'meshharbor-rc-resolution.v2:'

const SCALE_MODE_STORAGE_KEY = 'meshharbor-rc-scale-mode'
const SCALE_CUSTOM_PCT_STORAGE_KEY = 'meshharbor-rc-scale-pct'
const SCROLL_AUTO_STORAGE_KEY = 'meshharbor-rc-scroll-auto'

function readStoredScaleMode(): RcScaleMode {
  try {
    const raw = globalThis.localStorage?.getItem(SCALE_MODE_STORAGE_KEY)
    if (raw === 'adaptive' || raw === 'fill' || raw === 'original' || raw === 'custom') return raw
  } catch {
    /* privacy mode → default */
  }
  return 'adaptive'
}

function readStoredScrollAuto(): boolean {
  try {
    return globalThis.localStorage?.getItem(SCROLL_AUTO_STORAGE_KEY) !== 'off'
  } catch {
    return true
  }
}

function persistScrollAuto(on: boolean) {
  try {
    if (on) globalThis.localStorage?.removeItem(SCROLL_AUTO_STORAGE_KEY)
    else globalThis.localStorage?.setItem(SCROLL_AUTO_STORAGE_KEY, 'off')
  } catch {
    /* best-effort */
  }
}

/** GhostDesk-style proportional auto-pan for overflow modes (`original` /
 *  `custom`). Maps pointer position inside `[edgeRatio, 1 - edgeRatio]` of the
 *  visible viewport smoothly onto `[0, maxScroll]` so hovering toward any edge
 *  reveals the full 1:1 or zoomed desktop without dragging scrollbars. Pure
 *  helper for unit tests. */
export function computeAutoScrollTarget(args: {
  localX: number
  localY: number
  clientWidth: number
  clientHeight: number
  scrollWidth: number
  scrollHeight: number
  edgeRatio?: number
}): { scrollLeft: number; scrollTop: number } | null {
  const maxX = Math.max(0, args.scrollWidth - args.clientWidth)
  const maxY = Math.max(0, args.scrollHeight - args.clientHeight)
  if (maxX <= 0 && maxY <= 0) return null
  const edge = Math.min(0.25, Math.max(0, args.edgeRatio ?? 0.08))
  const span = Math.max(1e-6, 1 - 2 * edge)
  const norm = (pos: number, size: number) => {
    if (size <= 0) return 0
    const r = pos / size
    return Math.min(1, Math.max(0, (r - edge) / span))
  }
  return {
    scrollLeft: maxX > 0 ? Math.round(norm(args.localX, args.clientWidth) * maxX) : 0,
    scrollTop: maxY > 0 ? Math.round(norm(args.localY, args.clientHeight) * maxY) : 0,
  }
}

function persistScaleMode(m: RcScaleMode) {
  try {
    globalThis.localStorage?.setItem(SCALE_MODE_STORAGE_KEY, m)
  } catch {
    /* best-effort */
  }
}

function readStoredScalePct(): number {
  try {
    const raw = globalThis.localStorage?.getItem(SCALE_CUSTOM_PCT_STORAGE_KEY)
    if (raw != null) {
      const n = Number(raw)
      if (Number.isFinite(n) && n >= 5 && n <= 1000) return n
    }
  } catch {
    /* privacy mode → default */
  }
  return 100
}

function persistScalePct(n: number) {
  try {
    globalThis.localStorage?.setItem(SCALE_CUSTOM_PCT_STORAGE_KEY, String(n))
  } catch {
    /* best-effort */
  }
}

/** FR-119 P1 — the viewer's frame-rate pick, per browser (a high-refresh screen
 *  is a property of where the viewer sits, not of the device it controls).
 *  60, today's rate, when nothing valid is stored. */
function readStoredFrameRate(): FrameRate {
  try {
    return toFrameRate(globalThis.localStorage?.getItem(FRAME_RATE_STORAGE_KEY)) ?? 60
  } catch {
    /* privacy mode: default */
  }
  return 60
}

function persistFrameRate(fps: FrameRate) {
  try {
    globalThis.localStorage?.setItem(FRAME_RATE_STORAGE_KEY, String(fps))
  } catch {
    /* best-effort */
  }
}

export function clampFitDimensions(
  stageWidthPx: number,
  stageHeightPx: number,
  nativeWidthPx?: number | null,
  nativeHeightPx?: number | null,
): { width: number; height: number } {
  let w = Math.max(160, Math.round(stageWidthPx) & ~1)
  let h = Math.max(90, Math.round(stageHeightPx) & ~1)
  if (
    typeof nativeWidthPx === 'number' &&
    nativeWidthPx > 0 &&
    typeof nativeHeightPx === 'number' &&
    nativeHeightPx > 0
  ) {
    w = Math.max(160, Math.min(w, Math.round(nativeWidthPx) & ~1))
    h = Math.max(90, Math.min(h, Math.round(nativeHeightPx) & ~1))
  }
  return { width: w, height: h }
}

export function readStoredResolution(agentId: string): RcResolutionSetting {
  try {
    const raw = globalThis.localStorage?.getItem(RESOLUTION_STORAGE_PREFIX + agentId)
    if (raw) {
      const parsed = JSON.parse(raw)
      if (
        parsed &&
        (parsed.mode === 'original' || parsed.mode === 'fit' || parsed.mode === 'custom')
      ) {
        return {
          mode: parsed.mode,
          width: typeof parsed.width === 'number' ? parsed.width : undefined,
          height: typeof parsed.height === 'number' ? parsed.height : undefined,
        }
      }
    }
  } catch {
    /* fall through to default */
  }
  // 2026-11-09 — default is FIT: stream at min(controller viewport × DPR,
  // host native resolution) so software encoders on high-resolution hosts
  // stay within the 33 ms 30-fps budget out of the box without upscaling.
  // Explicit user choices ('original', 'fit', 'custom') are persisted under
  // `meshharbor-rc-resolution.v2:<agentId>`; default sessions never write to
  // localStorage.
  return { mode: 'fit' }
}

function persistResolution(agentId: string, s: RcResolutionSetting) {
  try {
    globalThis.localStorage?.setItem(
      RESOLUTION_STORAGE_PREFIX + agentId,
      JSON.stringify(s),
    )
  } catch {
    /* best-effort */
  }
}

/** Per-agent codec override (2026-07-28): an explicit Codec-picker choice on
 *  agent X sticks for X across sessions; "Auto" clears X's override so the
 *  global (per-browser) default applies again. Restored in `connect()` via
 *  the persist-FREE apply path — restoring through the `codecChoice` setter
 *  would rewrite the four GLOBAL keys and silently turn one agent's override
 *  into every agent's default. */
export const CODEC_STORAGE_PREFIX = 'meshharbor-rc-codec.v1:'

/** Every value the Codec picker can hold. The ONE list both the type and the
 *  storage allow-list derive from: `RcCodecChoice` is `typeof` this array, so a
 *  picker value that is not in it does not type-check anywhere. Before this the
 *  allow-list was a second, hand-maintained copy that missed `hevc-444`, so a
 *  per-agent HEVC 4:4:4 override was written and never read back. */
export const RC_CODEC_CHOICES = [
  'auto',
  'av1',
  'hevc',
  'hevc-444',
  'vp9',
  'vp9-444',
  'vp9-420',
  'h264',
  // FR-77 P3b — H.264 High 4:4:4 (NVENC encode, software decode).
  'h264-444',
  // FR-77 — the two-axis picker: codec "Auto" with an explicit chroma format.
  'auto-444',
  'auto-420',
] as const

export function readStoredCodecChoice(agentId: string): RcCodecChoice | null {
  try {
    const raw = globalThis.localStorage?.getItem(CODEC_STORAGE_PREFIX + agentId)
    if (
      raw &&
      raw !== 'auto' &&
      (RC_CODEC_CHOICES as readonly string[]).includes(raw)
    ) {
      return raw as RcCodecChoice
    }
  } catch {
    /* privacy mode → no override */
  }
  return null
}

export function persistCodecChoice(agentId: string, choice: RcCodecChoice | null) {
  try {
    if (choice == null || choice === 'auto') {
      globalThis.localStorage?.removeItem(CODEC_STORAGE_PREFIX + agentId)
    } else {
      globalThis.localStorage?.setItem(CODEC_STORAGE_PREFIX + agentId, choice)
    }
  } catch {
    /* best-effort */
  }
}

/** Pure decision core for the connect-time pick-vs-restore precedence
 *  (mirrors the rc.190 resolution guard) — unit-tested. Returns what
 *  `connect()` should do: persist the fresh user pick, apply the stored
 *  override, or leave the global default alone. */
export function codecConnectAction(
  userPickedThisSession: boolean,
  stored: RcCodecChoice | null,
): 'persist-pick' | 'apply-stored' | 'none' {
  if (userPickedThisSession) return 'persist-pick'
  if (stored) return 'apply-stored'
  return 'none'
}

/** Translate an `RcResolutionSetting` into the exact JSON shape the
 *  agent's control-DC handler expects. Returns `null` when the
 *  setting is invalid (fit/custom with no dims) — the caller drops
 *  the send rather than emitting a half-formed message. Exported
 *  for tests so the wire format is locked. */
export function resolutionWireMessage(
  s: RcResolutionSetting,
): Record<string, unknown> | null {
  if (s.mode === 'original') {
    return { t: 'rc:resolution', mode: 'original' }
  }
  // fit + custom both require positive integer dims. Missing or
  // zero/negative values return null so the caller drops the send
  // rather than emitting an invalid message.
  if (s.width == null || s.height == null) return null
  if (!Number.isFinite(s.width) || !Number.isFinite(s.height)) return null
  const w = Math.round(s.width)
  const h = Math.round(s.height)
  if (w < 1 || h < 1) return null
  return { t: 'rc:resolution', mode: s.mode, width: w, height: h }
}

/** Translate an `RcResolutionSetting` into the optional `initial_resolution`
 *  field carried on `rc:session.request` (`{ mode, max_w, max_h }`). Returns
 *  `null` when `fit`/`custom` dimensions are not yet known. */
export function initialResolutionWireField(
  s: RcResolutionSetting,
): { mode: RcResolutionMode; max_w?: number; max_h?: number } | null {
  if (s.mode === 'original') {
    return { mode: 'original' }
  }
  if (s.width == null || s.height == null) return null
  if (!Number.isFinite(s.width) || !Number.isFinite(s.height)) return null
  const w = Math.round(s.width)
  const h = Math.round(s.height)
  if (w < 1 || h < 1) return null
  return { mode: s.mode, max_w: w, max_h: h }
}

/** rc.188 — viewer→agent sustainable-rate feedback. Each stats window the
 *  active decode worker reports the fps it actually DECODED plus whether it
 *  dropped frames to a decode backlog; the agent's `ViewerRateController` folds
 *  this into a send-fps cap so it stops firehosing faster than THIS viewer can
 *  decode (which is what caused the freeze spiral: queue backs up → drop deltas
 *  → request a heavy IDR → even harder to decode → 1-2 s hang). Replaces the
 *  rc.187 auto-resolution ladder + the rc.184 keyframe-request-rate heuristic
 *  with one direct measured signal. Pure so the wire shape is unit-tested. */
export function decodeStatWireMessage(
  fps: number,
  struggling: boolean,
  age?: { avgMs: number; minMs: number } | null,
  probeRttMs?: number | null,
  link?: { rxBps: number; queueMs: number | null } | null,
  arrival?: { avgMs: number } | null,
): Record<string, unknown> {
  const f = Number.isFinite(fps) && fps > 0 ? Math.min(Math.round(fps), 240) : 0
  const msg: Record<string, unknown> = { t: 'rc:decodestat', fps: f, struggling: !!struggling }
  // FR-15 — the window's paint age (average) and its minimum, which the
  // agent uses as the path-floor sample. Sent only when the FR-1 P7 clock
  // probe has locked AND frames actually painted this window: an absent
  // pair means "no signal" to the agent's age loop, which is different
  // from (and must not be reported as) a 0 ms age. Both are clamped to
  // the u16 the agent packs them into.
  const clamp = (v: number) => Math.min(Math.max(Math.round(v), 0), 65535)
  if (age && Number.isFinite(age.avgMs) && Number.isFinite(age.minMs)) {
    msg.age_ms = clamp(age.avgMs)
    msg.age_min_ms = clamp(age.minMs)
    // FR-15 P2 — the probe's own round trip travels WITH the age, because
    // the agent cannot otherwise tell a real path floor from a clock-biased
    // one: half of this is the smallest age the path can physically produce.
    // Sent only alongside an age (it is meaningless on its own) and only
    // when a probe has actually landed.
    if (typeof probeRttMs === 'number' && Number.isFinite(probeRttMs) && probeRttMs >= 0) {
      msg.probe_rtt_ms = clamp(probeRttMs)
    }
    // FR-70 M0 — the window's age at ARRIVAL (same clock mapping as
    // `age_ms`, so it rides only alongside it). The agent splits the fused
    // age with it: viewer = age − arrival, transit = arrival − its own
    // send-queue wait. Clamped to ≥ 1 because 0 is the agent's "absent"
    // sentinel for this slot.
    if (arrival && Number.isFinite(arrival.avgMs)) {
      msg.arr_ms = Math.max(clamp(arrival.avgMs), 1)
    }
  }
  // FR-59 P3 — the link report: what actually arrived this window, and how
  // much the transit queue grew. Sent as a PAIR and only when both are
  // real: `rx_bps` on its own is a lower bound on capacity (a static
  // desktop sends a few KB/s), so the agent may only read it as a ceiling
  // while the queue is also growing — see `viewer_rate::LinkLoop`. Sent
  // independently of `age`, deliberately: neither value needs the clock
  // probe, which is the whole reason this exists.
  if (
    link &&
    Number.isFinite(link.rxBps) &&
    link.rxBps >= 0 &&
    typeof link.queueMs === 'number' &&
    Number.isFinite(link.queueMs)
  ) {
    msg.rx_bps = Math.min(Math.max(Math.round(link.rxBps), 0), 4_294_967_295)
    // The agent packs this into an i16; clamp here so a pathological
    // window cannot wrap into its own sign.
    msg.queue_ms = Math.min(Math.max(Math.round(link.queueMs), -32768), 32767)
  }
  return msg
}

/** Which render path the viewer uses for the inbound video track.
 *  - `video`: classic `<video>` element bound to a MediaStream. Goes
 *    through Chrome's built-in jitter buffer (~80 ms soft floor).
 *  - `webcodecs`: a Web Worker receives encoded RTP frames via
 *    `RTCRtpScriptTransform`, decodes them with `VideoDecoder`, and
 *    paints the results to an `OffscreenCanvas`. Bypasses the jitter
 *    buffer for measurable latency savings. Chrome-only in practice;
 *    falls back to `video` when `RTCRtpScriptTransform` or
 *    `VideoDecoder` are unavailable. Takes effect on the next
 *    `connect()` — live sessions keep whatever path they started
 *    with, since swapping receiver transforms mid-session tears
 *    down the decoder. */
export type RcRenderPath = 'video' | 'webcodecs'

const RENDER_PATH_STORAGE_KEY = 'meshharbor-rc-render-path'

function readStoredRenderPath(): RcRenderPath {
  try {
    const raw = globalThis.localStorage?.getItem(RENDER_PATH_STORAGE_KEY)
    if (raw === 'webcodecs' || raw === 'video') return raw
  } catch {
    /* privacy mode → default */
  }
  return 'video'
}

function persistRenderPath(p: RcRenderPath) {
  try {
    globalThis.localStorage?.setItem(RENDER_PATH_STORAGE_KEY, p)
  } catch {
    /* best-effort */
  }
}

// P1 (Parsec-class plan) — viewer-pipeline diagnosis knobs. All localStorage,
// all per-viewer, all live-flippable without a redeploy:
//  - meshharbor-rc-ctx-mode: 2D-context A/B ('legacy' | 'opaque' |
//    'opaque-desync'; default opaque-desync — alpha:false enables the opaque
//    compositor fast path, desynchronized requests the low-latency swap
//    chain).
//  - meshharbor-rc-per-frame-msg=1: restore the legacy per-decoded-frame
//    worker→main message + reactive increment (default OFF — it was ~60
//    messages + 60 Vue triggers per second of pure overhead).
//  - meshharbor-rc-diag-hud=1: render the per-hop diagnostics row in the HUD.
const CTX_MODE_STORAGE_KEY = 'meshharbor-rc-ctx-mode'
const PER_FRAME_MSG_STORAGE_KEY = 'meshharbor-rc-per-frame-msg'
const DIAG_HUD_STORAGE_KEY = 'meshharbor-rc-diag-hud'

export function storedCtxMode(): CtxMode {
  try {
    return normalizeCtxMode(globalThis.localStorage?.getItem(CTX_MODE_STORAGE_KEY))
  } catch {
    return 'opaque-desync'
  }
}

export function storedPerFrameMsg(): boolean {
  try {
    return globalThis.localStorage?.getItem(PER_FRAME_MSG_STORAGE_KEY) === '1'
  } catch {
    return false
  }
}

// P6 (Parsec-class plan) — flow-control knobs for the field-tuning round.
// All localStorage, all default to today's baked values; proven values get
// baked as the new defaults in a follow-up (one constant per field round):
//  - meshharbor-rc-max-queue: worker decode-queue depth above which deltas are
//    dropped + an IDR resync is requested (default 4, clamp 1..60).
//  - meshharbor-rc-struggle-queue: queue depth that makes a 1 s stats window
//    "bad" for the struggling rule (default 2, clamp 0..59).
//  - meshharbor-rc-struggle-windows: consecutive bad windows before the
//    struggling bit is sent to the agent (default 2; 1 = the legacy
//    instantaneous rule, clamp 1..10).
const MAX_QUEUE_STORAGE_KEY = 'meshharbor-rc-max-queue'
const STRUGGLE_QUEUE_STORAGE_KEY = 'meshharbor-rc-struggle-queue'
const STRUGGLE_WINDOWS_STORAGE_KEY = 'meshharbor-rc-struggle-windows'

export interface RcFlowParams {
  maxQueue: number
  struggleQueue: number
  struggleWindows: number
}

/** Read the P6 flow-control knobs (pure + exported so the defaults and
 *  clamps are locked by unit tests). Read once per composable — a knob
 *  change needs a page refresh, like every other `meshharbor-rc-*` knob. */
export function storedFlowParams(): RcFlowParams {
  let mq: string | null = null
  let sq: string | null = null
  let sw: string | null = null
  try {
    mq = globalThis.localStorage?.getItem(MAX_QUEUE_STORAGE_KEY) ?? null
    sq = globalThis.localStorage?.getItem(STRUGGLE_QUEUE_STORAGE_KEY) ?? null
    sw = globalThis.localStorage?.getItem(STRUGGLE_WINDOWS_STORAGE_KEY) ?? null
  } catch {
    /* privacy mode → defaults */
  }
  return {
    maxQueue: normalizeIntKnob(mq, DEFAULT_MAX_DECODE_QUEUE, 1, 60),
    struggleQueue: normalizeIntKnob(sq, DEFAULT_STRUGGLE_QUEUE, 0, 59),
    struggleWindows: normalizeIntKnob(sw, DEFAULT_STRUGGLE_WINDOWS, 1, 10),
  }
}

/** FR-98 C3 — `meshharbor-rc-input-gap`: the pointer-move coalescing gap in ms.
 *  Default 8 (≈125 Hz, FR-1 P6), clamped to 0..16; 0 sends every pointer
 *  event as it arrives. A knob for the field A/B: FR-98 keeps a cadence
 *  change only if L4 shows it moving input to photon. Read once per
 *  composable, like every other `meshharbor-rc-*` knob. Pure + exported for
 *  tests. */
export const INPUT_GAP_STORAGE_KEY = 'meshharbor-rc-input-gap'
export const DEFAULT_INPUT_GAP_MS = 8

export function storedInputGapMs(): number {
  try {
    return normalizeIntKnob(
      globalThis.localStorage?.getItem(INPUT_GAP_STORAGE_KEY),
      DEFAULT_INPUT_GAP_MS,
      0,
      16,
    )
  } catch {
    return DEFAULT_INPUT_GAP_MS
  }
}

export function diagHudEnabled(): boolean {
  try {
    return globalThis.localStorage?.getItem(DIAG_HUD_STORAGE_KEY) === '1'
  } catch {
    return false
  }
}

// FR-26 — which quality pills the toolbar readout shows, per user.
//
// The readout grew one pill at a time until it was six wide, and the only
// way to influence it was an undiscoverable `meshharbor-rc-diag-hud=1`
// localStorage flag. Now every pill has a checkbox in Viewer settings.
// Everything is ON by default except `paint`: the per-hop numbers answer a
// question ("is the fps ceiling paint-, decode- or main-thread-bound?")
// that only matters while you are chasing it.
const METRICS_STORAGE_KEY = 'meshharbor-rc-metrics'

export interface RcMetricToggles {
  codec: boolean
  bitrate: boolean
  fps: boolean
  resolution: boolean
  age: boolean
  /** FR-74 P4 — the display-scale pill (1:1 check). */
  scale: boolean
  paint: boolean
}

export const DEFAULT_RC_METRICS: RcMetricToggles = {
  codec: true,
  bitrate: true,
  fps: true,
  resolution: true,
  age: true,
  scale: true,
  paint: false,
}

/**
 * Read the per-pill preference. Anything unreadable, corrupt or partial
 * falls back **per key**, so a stored object written by an older build
 * (fewer pills) keeps working and newly added pills appear rather than
 * silently reading as `false`.
 *
 * ⚠️ `paint` additionally inherits the legacy `meshharbor-rc-diag-hud=1` flag
 * the first time, so anyone who set it by hand keeps their HUD.
 */
export function storedMetricToggles(): RcMetricToggles {
  let parsed: Partial<RcMetricToggles> = {}
  try {
    const raw = globalThis.localStorage?.getItem(METRICS_STORAGE_KEY)
    const obj = raw ? JSON.parse(raw) : null
    if (obj && typeof obj === 'object' && !Array.isArray(obj)) parsed = obj
  } catch {
    /* privacy mode / corrupt JSON — defaults */
  }
  const pick = (k: keyof RcMetricToggles): boolean =>
    typeof parsed[k] === 'boolean' ? (parsed[k] as boolean) : DEFAULT_RC_METRICS[k]
  return {
    codec: pick('codec'),
    bitrate: pick('bitrate'),
    fps: pick('fps'),
    resolution: pick('resolution'),
    age: pick('age'),
    scale: pick('scale'),
    paint: typeof parsed.paint === 'boolean' ? parsed.paint : diagHudEnabled(),
  }
}

export function persistMetricToggles(m: RcMetricToggles): void {
  try {
    globalThis.localStorage?.setItem(METRICS_STORAGE_KEY, JSON.stringify(m))
  } catch {
    /* non-fatal — the toggles just won't survive this session */
  }
}

// P7 (Parsec-class plan) — FSR sharpening knobs (see rc-fsr-render.ts).
//  - meshharbor-rc-sharpen: 'auto' | 'on' | 'off'. Default 'auto' — the EASU+
//    RCAS upscale engages only when the decoded stream is SMALLER than the
//    viewer's window needs (the Smoother/relay rungs). Doubles as the field
//    escape hatch: localStorage.setItem('meshharbor-rc-sharpen','off') + refresh.
//  - meshharbor-rc-fsr-sharpness: RCAS sharpness in AMD stops (default 0.25,
//    clamp 0..2; LOWER = sharper). Tuning-only — no UI.
const SHARPEN_STORAGE_KEY = 'meshharbor-rc-sharpen'
const FSR_SHARPNESS_STORAGE_KEY = 'meshharbor-rc-fsr-sharpness'

export function storedSharpenMode(): SharpenMode {
  try {
    return normalizeSharpenMode(globalThis.localStorage?.getItem(SHARPEN_STORAGE_KEY))
  } catch {
    // FR-26 - unreadable storage gets the same default a fresh profile does.
    return 'on'
  }
}

export function storedSharpness(): number {
  try {
    const raw = globalThis.localStorage?.getItem(FSR_SHARPNESS_STORAGE_KEY)
    return raw === null || raw === undefined ? DEFAULT_RCAS_SHARPNESS : normalizeSharpness(raw)
  } catch {
    return DEFAULT_RCAS_SHARPNESS
  }
}

function persistSharpenMode(m: SharpenMode) {
  try {
    globalThis.localStorage?.setItem(SHARPEN_STORAGE_KEY, m)
  } catch {
    /* best-effort */
  }
}

/** P7 — report the canvas element's CSS box + devicePixelRatio to a DC
 *  video worker (drives the FSR backing-store sizing policy). Posts once
 *  immediately, then on element resize (150 ms trailing debounce — a
 *  backing realloc is cheap, no encoder rebuild involved) and on window
 *  `resize` (catches browser-zoom / monitor-move DPR changes that don't
 *  change the element box). Returns a cleanup closure. */
export function startViewportReporter(el: HTMLCanvasElement, worker: Worker): () => void {
  let timer: ReturnType<typeof setTimeout> | null = null
  const post = () => {
    timer = null
    const rect = el.getBoundingClientRect()
    try {
      worker.postMessage({
        type: 'viewport',
        cssW: rect.width,
        cssH: rect.height,
        dpr: globalThis.devicePixelRatio ?? 1,
      })
    } catch {
      /* worker torn down mid-report */
    }
  }
  const schedule = () => {
    if (timer !== null) clearTimeout(timer)
    timer = setTimeout(post, 150)
  }
  post()
  let ro: ResizeObserver | null = null
  if (typeof ResizeObserver !== 'undefined') {
    ro = new ResizeObserver(schedule)
    ro.observe(el)
  }
  globalThis.addEventListener?.('resize', schedule)
  return () => {
    if (timer !== null) clearTimeout(timer)
    ro?.disconnect()
    globalThis.removeEventListener?.('resize', schedule)
  }
}

/** P2 — restore the LEGACY H.264 mapping (RTP track + `<video>`) for the
 *  explicit H.264 codec choice. Escape hatch for the `data-channel-h264`
 *  rollout; see `codecChoiceToSettings`. */
const H264_RTP_STORAGE_KEY = 'meshharbor-rc-h264-rtp'

export function storedH264Rtp(): boolean {
  try {
    return globalThis.localStorage?.getItem(H264_RTP_STORAGE_KEY) === '1'
  } catch {
    return false
  }
}

/** P1 — one stats-window of per-hop pipeline diagnostics (worker hops + the
 *  main thread's long-task pressure). Consumed by the diag HUD. */
export type RcDecodeDiag = {
  paint: HopWindow | null
  fwd: HopWindow | null
  decode: HopWindow | null
  /** FR-1 P7 — end-to-end frame age at paint (agent framing → canvas),
   *  on the agent's clock mapped via the rc:clock probe. Null until the
   *  probe lands (old agents never echo — the field just stays null). */
  age: HopWindow | null
  /** FR-70 M0 — the age at ARRIVAL (last chunk in the worker), same clock
   *  mapping as `age`; and the local arrival→paint time. `age − arrival`
   *  is what this browser adds; `arrival` minus the agent's send-queue
   *  wait is the transit. Absent from workers older than M0. */
  arrival?: HopWindow | null
  viewer?: HopWindow | null
  /** FR-1 P7 — control-DC round trip of the best retained clock probe. */
  probeRttMs: number | null
  outGapMaxMs: number
  queue: number
  droppedTotal: number
  ctxMode: string
  longTasksPerSec: number
  longTaskMsPerSec: number
  /** Wave 2 — host encode time & telemetry / FEC / pacer / lossless counters. */
  hostEncode?: HopWindow | null
  hostEncodeUs?: number | null
  lastInputSeq?: number | null
  fecRecovered?: number
  pacerDropped?: number
  losslessTilesApplied?: number
}

/** Feature-detect WebCodecs + RTCRtpScriptTransform. Returns true only
 *  when both pieces are present — Firefox has VideoDecoder but exposes
 *  insertable streams via a different API, so the toggle stays off
 *  there until we add that path too. Exported for vitest. */
export function isWebCodecsSupported(): boolean {
  const g = globalThis as unknown as {
    RTCRtpScriptTransform?: unknown
    VideoDecoder?: unknown
  }
  return typeof g.RTCRtpScriptTransform === 'function'
    && typeof g.VideoDecoder === 'function'
}

/** Which video transport the viewer prefers for inbound frames.
 *  - `webrtc`: classic WebRTC video track. The default. Works on
 *    every browser; pixels go through Chrome's chroma-subsampled
 *    (4:2:0) decode path for every codec.
 *  - `data-channel-vp9-444`: VP9 profile 1 (8-bit 4:4:4) frames over
 *    an RTCDataChannel named `video-bytes`, decoded with WebCodecs
 *    `VideoDecoder` and painted to a canvas. Bypasses the WebRTC
 *    pipeline's 4:2:0 enforcement so screen-content text stays
 *    crisp. Requires `VideoDecoder.isConfigSupported({codec:
 *    'vp09.01.10.08'})` and an agent that advertises
 *    `data-channel-vp9-444` in its `AgentCaps.transports`. Falls
 *    back to `webrtc` silently when either side lacks support.
 *    Takes effect on the next `connect()`. */
export type RcVideoTransport =
  | 'auto'
  | 'webrtc'
  | 'data-channel-vp9-444'
  | 'data-channel-hevc'
  | 'data-channel-av1'
  | 'data-channel-h264'

/** rc.190.1 — key bumped as a ONE-TIME migration to the new Auto
 *  default (same rationale as the resolution-prefix bump: transports
 *  toggled during the earlier debugging rounds would silently block the
 *  HW×HW auto-rank forever). Explicit picks made from now on persist. */
const VIDEO_TRANSPORT_STORAGE_KEY = 'meshharbor-rc-video-transport.v2'

/** rc.62 — localStorage key for the per-browser VP9 chroma preference.
 *  Recognised values: `'auto'` (let the agent decide via env var),
 *  `'yuv420'` (VP9 profile 0, ~30% lower bandwidth), `'yuv444'`
 *  (VP9 profile 1, sharpest text). Default `'auto'` keeps rc.61
 *  behaviour for browsers that don't see the dropdown yet. */
const VP9_CHROMA_STORAGE_KEY = 'meshharbor-rc-vp9-chroma'

export type Vp9ChromaPref = 'auto' | 'yuv420' | 'yuv444'

function readStoredVp9Chroma(): Vp9ChromaPref {
  try {
    const raw = globalThis.localStorage?.getItem(VP9_CHROMA_STORAGE_KEY)
    if (raw === 'yuv420' || raw === 'yuv444' || raw === 'auto') return raw
  } catch {
    /* privacy mode → default */
  }
  return 'auto'
}

function persistVp9Chroma(c: Vp9ChromaPref) {
  try {
    globalThis.localStorage?.setItem(VP9_CHROMA_STORAGE_KEY, c)
  } catch {
    /* best-effort */
  }
}

function readStoredVideoTransport(): RcVideoTransport {
  try {
    const raw = globalThis.localStorage?.getItem(VIDEO_TRANSPORT_STORAGE_KEY)
    if (
      raw === 'data-channel-vp9-444'
      || raw === 'data-channel-hevc'
      || raw === 'data-channel-av1'
      || raw === 'webrtc'
      || raw === 'auto'
    )
      return raw
  } catch {
    /* privacy mode → default */
  }
  // rc.190 — default is AUTO: rank the transports by what's HARDWARE on
  // BOTH ends (agent hw_encoders × viewer MediaCapabilities) at connect
  // time. Users who explicitly picked a transport (any stored value,
  // incl. 'webrtc' written by a toggle) keep their choice.
  return 'auto'
}

function persistVideoTransport(t: RcVideoTransport) {
  try {
    globalThis.localStorage?.setItem(VIDEO_TRANSPORT_STORAGE_KEY, t)
  } catch {
    /* best-effort */
  }
}

/** Opt-in "receive host audio" preference. localStorage key for the
 *  per-browser flag. When on, the controller adds a `recvonly` audio
 *  transceiver at `connect()` time AND sets `audio_enabled: true` in
 *  the `rc:session.request` payload; the agent only attaches an Opus
 *  track when it *also* advertises `"opus"` in `AgentCaps.audio` and
 *  was built with the `audio` feature — otherwise it silently ignores
 *  the flag (graceful no-op). Default OFF so audio stays opt-in and no
 *  autoplay-with-sound prompt fires unless the user asked for it. */
const AUDIO_ENABLED_STORAGE_KEY = 'meshharbor-rc-audio-enabled'

/** Read the persisted audio-enabled flag. Pure + exported so the wire
 *  contract (default OFF, exact truthy value) is locked by a unit
 *  test alongside the request-payload builder. */
export function readStoredAudioEnabled(): boolean {
  try {
    return globalThis.localStorage?.getItem(AUDIO_ENABLED_STORAGE_KEY) === '1'
  } catch {
    /* privacy mode → default OFF */
    return false
  }
}

/** Persist the audio-enabled flag (`'1'` on, key removed off). */
export function persistAudioEnabled(on: boolean) {
  try {
    if (on) globalThis.localStorage?.setItem(AUDIO_ENABLED_STORAGE_KEY, '1')
    else globalThis.localStorage?.removeItem(AUDIO_ENABLED_STORAGE_KEY)
  } catch {
    /* best-effort */
  }
}

/** Pure builder for the audio-related fields of an `rc:session.request`.
 *  Returns `{ audio_enabled: true }` only when the user opted in; an
 *  empty object otherwise so pre-audio agents get the silent-by-default
 *  behaviour (`#[serde(default)]` on the agent side → `false`).
 *  Exported so the field name + presence semantics are locked by a
 *  unit test. */
export function audioRequestFields(audioEnabled: boolean): Record<string, unknown> {
  return audioEnabled ? { audio_enabled: true } : {}
}

/** Feature-detect VP9 profile 1 (8-bit 4:4:4) decode via WebCodecs.
 *  Returns `false` synchronously when the browser has no
 *  `VideoDecoder` at all; otherwise calls `isConfigSupported` and
 *  awaits the answer. Codec string is the WebCodecs canonical form
 *  for VP9 profile 1, bit depth 8 (`vp09.<profile>.<level>.<bit>`).
 *
 *  Exported for tests so the codec string is locked alongside the
 *  worker's `VideoDecoder.configure` call. */
export async function isVp9_444DecodeSupported(): Promise<boolean> {
  const g = globalThis as unknown as {
    VideoDecoder?: { isConfigSupported?: (cfg: { codec: string }) => Promise<{ supported?: boolean }> }
  }
  const isConfigSupported = g.VideoDecoder?.isConfigSupported
  if (typeof isConfigSupported !== 'function') return false
  try {
    const res = await isConfigSupported({ codec: 'vp09.01.10.08' })
    return res?.supported === true
  } catch {
    return false
  }
}

/** #2231 — the same probe for VP9 profile 0 (`vp09.00.10.08`, 4:2:0, 8-bit),
 *  the string the worker configures when the session runs at 4:2:0. Firefox's
 *  WebCodecs decodes profile 0 but not profile 1, so this is what lets it
 *  take the VP9 DataChannel instead of the RTP track. Exported for tests. */
export async function isVp9_420DecodeSupported(): Promise<boolean> {
  const g = globalThis as unknown as {
    VideoDecoder?: { isConfigSupported?: (cfg: { codec: string }) => Promise<{ supported?: boolean }> }
  }
  const isConfigSupported = g.VideoDecoder?.isConfigSupported
  if (typeof isConfigSupported !== 'function') return false
  try {
    const res = await isConfigSupported({ codec: 'vp09.00.10.08' })
    return res?.supported === true
  } catch {
    return false
  }
}

/** rc.78 — feature-detect HEVC decode via WebCodecs. rc.94 — probes
 *  `hev1.1.6.L153.B0` (Main profile, Level **5.1**), matching the
 *  worker's `DEFAULT_HEVC_CODEC`. MUST stay in sync with the worker:
 *  the probe has to declare the SAME level the worker will configure,
 *  or we'd green-light a level the decoder then rejects on real bytes.
 *  Bumped from L3.1 (`L93`) which maxed at ~1280×720 and rendered the
 *  field host's 1920×1200 capture as a black screen (see worker note).
 *  The composable probes once on construction + caches in
 *  `hevcSupported`; `connect()` re-probes on the off-chance the cache
 *  hasn't resolved yet.
 *
 *  Unlike VP9, HEVC has NO software fallback in WebCodecs — Chromium
 *  only enables HEVC decode when the OS provides a HW decoder.
 *  Returns false on:
 *  - any pre-WebCodecs browser (no `VideoDecoder` at all)
 *  - Linux Chromium without HW HEVC (typical default)
 *  - corporate Chrome with HEVC policy disabled
 *  - very old GPUs without HW HEVC
 *
 *  Exported for tests so the codec string is locked alongside the
 *  worker's `VideoDecoder.configure` call. */
export async function isHevcDecodeSupported(): Promise<boolean> {
  const g = globalThis as unknown as {
    VideoDecoder?: { isConfigSupported?: (cfg: { codec: string }) => Promise<{ supported?: boolean }> }
  }
  const isConfigSupported = g.VideoDecoder?.isConfigSupported
  if (typeof isConfigSupported !== 'function') return false
  try {
    const res = await isConfigSupported({ codec: 'hev1.1.6.L153.B0' })
    return res?.supported === true
  } catch {
    return false
  }
}

/** P7 — HEVC Rext (Range extensions) 8-bit 4:4:4 codec string, Level 5.1.
 *  The Annex-B no-description contract is identical to the Main-profile
 *  string the HEVC worker ships; only the profile fields differ
 *  (profile_idc 4 + the Rext compatibility flag). */
export const HEVC_REXT_CODEC_STRING = 'hev1.4.10.L153.B0'

/** P7 — Rext 4:4:4 decode probe. Chrome support is NARROW and there is no
 *  software HEVC fallback at all: Windows NVIDIA needs Chrome ≥137 +
 *  driver ≥572.16; Windows Intel Gen11+ has it since 117; most other
 *  combinations return false. The 4:4:4 picker entry AND the connect-time
 *  chroma_pref are both gated on this probe — a mismatch would black-screen
 *  (the exact VP9-profile-1 prefer-hardware lesson). */
export async function isHevcRextDecodeSupported(): Promise<boolean> {
  const g = globalThis as unknown as {
    VideoDecoder?: { isConfigSupported?: (cfg: { codec: string }) => Promise<{ supported?: boolean }> }
  }
  const isConfigSupported = g.VideoDecoder?.isConfigSupported
  if (typeof isConfigSupported !== 'function') return false
  try {
    const res = await isConfigSupported({ codec: HEVC_REXT_CODEC_STRING })
    return res?.supported === true
  } catch {
    return false
  }
}

/** rc.186 — HARDWARE-and-smooth HEVC decode probe.
 *
 *  `isHevcDecodeSupported()` (VideoDecoder.isConfigSupported) returns `true`
 *  even when the browser can only decode HEVC in SOFTWARE or via a HW path
 *  too slow for real-time — the comment above assumed "no SW fallback", but
 *  the field disproved it: a weak Intel iGPU (Iris Xe) reports HEVC support,
 *  picks HEVC-over-DC, then its decode queue backs up at 1080p+/40fps →
 *  periodic keyframe-request spiral → the 1-2 s hang. The SAME viewer is
 *  perfectly smooth on VP9 4:2:0 (universal fixed-function HW decode).
 *
 *  `MediaCapabilities.decodingInfo()` exposes the two signals that matter:
 *  `smooth` (can sustain the target framerate) + `powerEfficient` (uses
 *  fixed-function silicon, not the CPU / GPU shaders). We require BOTH at a
 *  representative 1920×1200@60 before PREFERRING HEVC; otherwise the caller
 *  falls back to VP9 4:2:0. Biasing toward VP9 is cheap (it's HW-decoded
 *  everywhere) and avoids the software-HEVC hang. Decoding is still probed
 *  via `isHevcDecodeSupported()` for the worker — this only gates the
 *  transport *preference*. */
export async function isHevcHwDecodeSupported(): Promise<boolean> {
  const mc = (
    navigator as Navigator & {
      mediaCapabilities?: {
        decodingInfo?: (cfg: unknown) => Promise<{
          supported?: boolean
          smooth?: boolean
          powerEfficient?: boolean
        }>
      }
    }
  ).mediaCapabilities
  if (typeof mc?.decodingInfo !== 'function') return false
  try {
    const info = await mc.decodingInfo({
      type: 'file',
      video: {
        contentType: 'video/mp4; codecs="hev1.1.6.L153.B0"',
        width: 1920,
        height: 1200,
        bitrate: 8_000_000,
        framerate: 60,
      },
    })
    return info.supported === true && info.smooth === true && info.powerEfficient === true
  } catch {
    return false
  }
}

/** rc.191 — wire shape for the display-match request (the agent switches
 *  its display to the largest mode fitting the viewer's stage, making the
 *  pixel chain 1:1 — see the agent's `display_match` module). `null` dims
 *  = disable/restore. Pure + exported so the shape is test-locked. */
export function displayMatchWireMessage(
  dims: { width: number; height: number } | null,
): Record<string, unknown> {
  if (!dims || !Number.isFinite(dims.width) || !Number.isFinite(dims.height)) {
    return { t: 'rc:display-match', enable: false }
  }
  return {
    t: 'rc:display-match',
    width: Math.max(1, Math.round(dims.width)),
    height: Math.max(1, Math.round(dims.height)),
  }
}

/** #2638 - a request the control channel cannot carry yet, held until it
 *  opens. The newest wins, and a held `null` (turn it off) is a request too.
 *  The viewer re-sends its display-match preference when the session turns
 *  `connected`, which is the peer connection's state; the control channel
 *  opens after it, so a send that waited for nothing was dropped and the
 *  default-ON preference never reached a host. */
export class HeldRequest<T> {
  private held: { value: T } | null = null
  hold(value: T): void {
    this.held = { value }
  }
  clear(): void {
    this.held = null
  }
  /** The held request, once; `null` when nothing is held. */
  take(): { value: T } | null {
    const h = this.held
    this.held = null
    return h
  }
}

/** rc.190 — the AV1 codec string for the `data-channel-av1` transport.
 *  Main profile (0), seq_level_idx 13 = Level 5.1 (covers 4K@60 — the
 *  HEVC L3.1 lesson: the declared level is a MAX, a smaller stream
 *  decodes fine under it, but a level BELOW the stream's resolution
 *  hard-rejects), Main tier, 8-bit. Shared by the probe + the decode
 *  worker `configure()` so they can't drift. */
export const AV1_CODEC_STRING = 'av01.0.13M.08'

/** rc.190 — feature-detect AV1 decode via WebCodecs. Chromium ships an
 *  in-tree dav1d SOFTWARE decoder, so unlike HEVC this is ~always true
 *  on Chrome — it gates the explicit user pick, not the auto-rank
 *  (which requires `isAv1HwDecodeSupported`). */
export async function isAv1DecodeSupported(): Promise<boolean> {
  const g = globalThis as unknown as {
    VideoDecoder?: { isConfigSupported?: (cfg: { codec: string }) => Promise<{ supported?: boolean }> }
  }
  const isConfigSupported = g.VideoDecoder?.isConfigSupported
  if (typeof isConfigSupported !== 'function') return false
  try {
    const res = await isConfigSupported({ codec: AV1_CODEC_STRING })
    return res?.supported === true
  } catch {
    return false
  }
}

/** rc.190 — HARDWARE-and-smooth AV1 decode probe (MediaCapabilities
 *  `smooth` + `powerEfficient`, same contract as the HEVC HW probe).
 *  dav1d SW decode exists everywhere, so `powerEfficient` is what
 *  separates a Gen12-Iris-Xe/RTX/RDNA2 viewer (fixed-function AV1
 *  decode) from a weak CPU grinding 4K AV1 in software. */
export async function isAv1HwDecodeSupported(): Promise<boolean> {
  const mc = (
    navigator as Navigator & {
      mediaCapabilities?: {
        decodingInfo?: (cfg: unknown) => Promise<{
          supported?: boolean
          smooth?: boolean
          powerEfficient?: boolean
        }>
      }
    }
  ).mediaCapabilities
  if (typeof mc?.decodingInfo !== 'function') return false
  try {
    const info = await mc.decodingInfo({
      type: 'file',
      video: {
        contentType: `video/mp4; codecs="${AV1_CODEC_STRING}"`,
        width: 1920,
        height: 1200,
        bitrate: 8_000_000,
        framerate: 60,
      },
    })
    return info.supported === true && info.smooth === true && info.powerEfficient === true
  } catch {
    return false
  }
}

/** rc.190 — HARDWARE-and-smooth VP9 profile-0 decode probe, for the
 *  auto-rank + the viewer-decode HUD badge. Profile 0 (4:2:0 8-bit) is
 *  the universally-HW-decoded VP9; profile 1 (4:4:4) is software
 *  everywhere and intentionally NOT probed here. */
export async function isVp9HwDecodeSupported(): Promise<boolean> {
  const mc = (
    navigator as Navigator & {
      mediaCapabilities?: {
        decodingInfo?: (cfg: unknown) => Promise<{
          supported?: boolean
          smooth?: boolean
          powerEfficient?: boolean
        }>
      }
    }
  ).mediaCapabilities
  if (typeof mc?.decodingInfo !== 'function') return false
  try {
    const info = await mc.decodingInfo({
      type: 'file',
      video: {
        contentType: 'video/mp4; codecs="vp09.00.10.08"',
        width: 1920,
        height: 1200,
        bitrate: 8_000_000,
        framerate: 60,
      },
    })
    return info.supported === true && info.smooth === true && info.powerEfficient === true
  } catch {
    return false
  }
}

/** P2 (Parsec-class plan) — H.264-over-DC codec-string probe ladder.
 *  Declared-max levels (a smaller stream decodes under them — the rc.94
 *  HEVC L93→L153 lesson): High@L5.2 (4K60), High@L5.1, High@L4.2. The
 *  agent ships Annex-B with in-band SPS/PPS; per the WebCodecs AVC
 *  registry an `avc1.*` config WITHOUT `description` means Annex-B —
 *  the same description-less contract the `hev1` path has shipped for
 *  months. */
export const H264_DC_CODEC_CANDIDATES = ['avc1.640034', 'avc1.640033', 'avc1.64002A'] as const

/** P2 — first Annex-B avc1 codec string this browser's VideoDecoder
 *  accepts, or null when none (→ the caller stays on the RTP track). */
export async function isH264DcDecodeSupported(): Promise<string | null> {
  const g = globalThis as unknown as {
    VideoDecoder?: { isConfigSupported?: (cfg: { codec: string }) => Promise<{ supported?: boolean }> }
  }
  const isConfigSupported = g.VideoDecoder?.isConfigSupported
  if (typeof isConfigSupported !== 'function') return null
  for (const codec of H264_DC_CODEC_CANDIDATES) {
    try {
      const res = await isConfigSupported({ codec })
      if (res?.supported === true) return codec
    } catch {
      /* try the next level down */
    }
  }
  return null
}

/** FR-77 P3b — H.264 High 4:4:4 Predictive (profile_idc 244 = 0xF4) over the
 *  same Annex-B, description-less contract as the 4:2:0 DC path, at the same
 *  declared-max level ladder. Chrome decodes it in SOFTWARE only (no D3D11 /
 *  VT profile for High 4:4:4), which the auto-rank prices in. */
export const H264_HIGH444_CODEC_CANDIDATES = ['avc1.F40034', 'avc1.F40033', 'avc1.F4002A'] as const

/** FR-77 P3b — first High 4:4:4 avc1 codec string this browser's
 *  VideoDecoder accepts, or null (the caller keeps the session on 4:2:0). */
export async function isH264High444DecodeSupported(): Promise<string | null> {
  const g = globalThis as unknown as {
    VideoDecoder?: { isConfigSupported?: (cfg: { codec: string }) => Promise<{ supported?: boolean }> }
  }
  const isConfigSupported = g.VideoDecoder?.isConfigSupported
  if (typeof isConfigSupported !== 'function') return null
  for (const codec of H264_HIGH444_CODEC_CANDIDATES) {
    try {
      const res = await isConfigSupported({ codec })
      if (res?.supported === true) return codec
    } catch {
      /* try the next level down */
    }
  }
  return null
}

/** P2 — HARDWARE-and-smooth H.264 decode probe (MediaCapabilities
 *  `smooth` + `powerEfficient`, same contract as the HEVC/AV1 HW probes).
 *  H.264 HW decode is near-universal, but the gate keeps the auto-rank
 *  honest on exotic viewers. */
export async function isH264HwDecodeSupported(): Promise<boolean> {
  const mc = (
    navigator as Navigator & {
      mediaCapabilities?: {
        decodingInfo?: (cfg: unknown) => Promise<{
          supported?: boolean
          smooth?: boolean
          powerEfficient?: boolean
        }>
      }
    }
  ).mediaCapabilities
  if (typeof mc?.decodingInfo !== 'function') return false
  try {
    const info = await mc.decodingInfo({
      type: 'file',
      video: {
        contentType: 'video/mp4; codecs="avc1.64002A"',
        width: 1920,
        height: 1200,
        bitrate: 8_000_000,
        framerate: 60,
      },
    })
    return info.supported === true && info.smooth === true && info.powerEfficient === true
  } catch {
    return false
  }
}

/**
 * FR-22 — memoise a capability probe for the lifetime of the page.
 *
 * ⚠️ Measured, not assumed. Driving a real session through the browser
 * caught `probes_ready: +1878 ms` on a reconnect — **45 % of that
 * connect's entire 4216 ms time-to-first-frame** — while other connects
 * in the same page showed 7-8 ms for identical work. `connect()` fires
 * seven of these concurrently on EVERY attempt and nothing cached them,
 * so every reconnect paid it again.
 *
 * Sound to cache because the answers cannot change while the page lives:
 * they describe this browser's decoders and this machine's GPU. A driver
 * change needs at minimum a reload, which clears this.
 *
 * The PROMISE is memoised, not the value. `connect()` launches these in
 * a `Promise.all`, so a value-only cache would still let a second caller
 * start a second probe while the first was in flight — precisely the
 * case that is slow.
 *
 * ⚠️ A rejection is NOT cached: every probe resolves `false` on failure
 * rather than throwing, so a cached rejection would be a permanent false
 * negative. Re-probing next call is the safe direction.
 *
 * ⚠️ Applied at the CALL SITE, not to the exported probes. The exported
 * `isXxxSupported` stay pure so they remain individually testable
 * against a stubbed `VideoDecoder` / `mediaCapabilities` — memoising
 * those directly made one existing test fail by serving a previous
 * test's stub, which is the same staleness this would cause for anyone
 * re-probing after an environment change.
 */
export function memoProbe<T>(fn: () => Promise<T>): () => Promise<T> {
  let inflight: Promise<T> | null = null
  return () => {
    if (inflight) return inflight
    const p = fn().catch((e) => {
      inflight = null
      throw e
    })
    inflight = p
    return p
  }
}

/** The probe set `connect()` runs on every attempt, cached per page. */
const probeAv1Hw = memoProbe(isAv1HwDecodeSupported)
const probeHevcHw = memoProbe(isHevcHwDecodeSupported)
const probeHevcDec = memoProbe(isHevcDecodeSupported)
const probeVp9Hw = memoProbe(isVp9HwDecodeSupported)
const probeVp9_444 = memoProbe(isVp9_444DecodeSupported)
const probeVp9_420 = memoProbe(isVp9_420DecodeSupported)
const probeH264Hw = memoProbe(isH264HwDecodeSupported)
const probeH264Dc = memoProbe(isH264DcDecodeSupported)
const probeAv1Dec = memoProbe(isAv1DecodeSupported)
const probeHevcRext = memoProbe(isHevcRextDecodeSupported)
const probeH264High444 = memoProbe(isH264High444DecodeSupported)

/** rc.190 — inputs to the pure transport auto-rank. `agentTransports` /
 *  `agentHwEncoders` come from `Agent.capabilities` (the agent's caps
 *  probe truth); the `viewer*` bits are this browser's MediaCapabilities
 *  probes. P2 adds `viewerH264Hw` (HW decode AND an accepted Annex-B
 *  avc1 config — see `isH264DcDecodeSupported`). */
export interface AutoTransportInputs {
  agentTransports: string[]
  agentHwEncoders: string[]
  viewerAv1Hw: boolean
  viewerHevcHw: boolean
  /** Whether WebCodecs `VideoDecoder.isConfigSupported('hev1…')` passed —
   *  the contract the HEVC-DC worker actually configures against.
   *  `viewerHevcHw` alone is a MediaCapabilities probe of the `<video>`
   *  pipeline, and the two DIVERGE on Edge: platform HEVC (HEVC Video
   *  Extensions) makes MC report supported+smooth while WebCodecs still
   *  refuses `hev1`, so the rank picked a transport whose worker then
   *  failed `configure()` — a black session the watchdog re-picked
   *  forever (field: CORPLAP-3, 2026-08-25). Same shape as P2's
   *  `viewerH264Hw = MC && accepted avc1 config`. */
  viewerHevcDecodable: boolean
  viewerVp9Hw: boolean
  viewerVp9Decodable: boolean
  /** #2231 — WebCodecs decodes VP9 profile 0 (`vp09.00.10.08`, 4:2:0).
   *  `viewerVp9Decodable` is the profile-1 probe; Firefox decodes profile 0
   *  only, and without this the VP9 DataChannel was never offered to it.
   *  Optional: absent reads as "not known", which changes nothing. */
  viewerVp9_420Decodable?: boolean
  /** #2231 — this browser can decode the RTP track's universal fallback,
   *  H.264: its receiver caps list H.264, or list nothing at all (which the
   *  agent reads as H.264). Optional: absent reads as "yes", the old
   *  assumption, so the profile-0 rung below stays off. */
  viewerRtpH264?: boolean
  viewerH264Hw: boolean
  /** The viewer's Priority dial. Only `sharper` changes the outcome, and
   *  only on the libvpx SW rung — see the chroma note on `pickAutoTransport`.
   *  Optional so existing callers/tests keep their meaning (absent =
   *  `balanced` = the pre-existing 4:2:0 behaviour). */
  priority?: RcPriority
  /** FR-77 — the chroma dropdown. `yuv444` puts the 4:4:4 cells first (HEVC
   *  Rext on a HW×HW pair, then VP9 profile 1) and falls back to the normal
   *  rank when the pair has none; `yuv420` pins every rung to 4:2:0; `auto`
   *  (or absent) lets the Priority dial decide — `sharper` then takes the
   *  HEVC 4:4:4 cell when the pair has it. */
  chromaPref?: 'auto' | 'yuv420' | 'yuv444'
  /** FR-77 — the agent advertises an HEVC 4:4:4 cell (`video_cells`, or the
   *  legacy `hevc_chroma`). Never optimistic: a chroma mismatch is a black
   *  screen. */
  agentHevc444?: boolean
  /** FR-77 — WebCodecs accepts the HEVC Rext codec string here. */
  viewerHevcRext?: boolean
  /** FR-77 P3b — the agent opened H.264 4:4:4 (NVENC High 4:4:4). */
  agentH264_444?: boolean
  /** FR-77 P3b — this browser decodes H.264 High 4:4:4 (software). */
  viewerH264High444?: boolean
  /** FR-77 P3b — the agent opened a HARDWARE VP9 4:4:4 cell (vp9_qsv profile 1). */
  agentVp9Hw444?: boolean
  /** The rate a real session measured the agent's software VP9 (libvpx)
   *  delivering at its smallest size — the libvpx cell's `sustain_fps`, or
   *  the live `rc:video-info` of this page's last session. Present only
   *  when it was slow; under `SW_SUSTAIN_PICK_FLOOR_FPS` the automatic pick
   *  leaves the software VP9 rung for the H.264 track. */
  agentVp9SwSustainFps?: number
}

/** Below this measured rate the software VP9 rung is not worth picking: a
 *  one-core server delivered 11-12 fps there at 1024 px, the pointer far
 *  ahead of the window it dragged, while H.264 cost half as much a frame. */
export const SW_SUSTAIN_PICK_FLOOR_FPS = 20

/** rc.190 — pure HW×HW transport rank for `videoTransport === 'auto'`.
 *
 *  Field lesson (2026-07-16, WINHOST-H/DEVBOX → WINHOST-A): VP9 is
 *  software-ENCODED on almost every host (only Intel Gen11+ iGPUs have
 *  VP9 encode silicon; NVIDIA/AMD never shipped it), and HEVC/AV1 can be
 *  software-DECODED on the viewer — a codec is only smooth when it's
 *  hardware on BOTH ends. Rank:
 *    1. AV1-DC   — agent HW av1 encoder  × viewer HW AV1 decode
 *    2. HEVC-DC  — agent HW hevc encoder × viewer HW HEVC decode
 *    3. VP9-DC 4:2:0 — agent HW vp9 encoder (vp9_qsv) × viewer HW VP9
 *    4. H264-DC  — agent HW h264 encoder × viewer HW H.264 decode (P2:
 *       HW×HW beats the SW-encode tier below on CPU cost and its ≤1920
 *       cap; H.264's poorer compression only matters on constrained
 *       links, which the relay clamps already govern)
 *    5. VP9-DC 4:2:0 — agent libvpx SW encode (the agent's rc.190 SW cap
 *       keeps it ≤1920 long edge) × viewer HW VP9 decode
 *    6. webrtc   — the REMB-adaptive H.264 track (universal fallback)
 *  Returns the transport (null = webrtc) + a chroma override ('yuv420'
 *  for the VP9 picks so the fallback never lands on software-decoded
 *  profile 1). Exported for vitest.
 *
 *  Chroma vs. the Priority dial: 4:2:0 is the right DEFAULT (it is the
 *  universally HW-decoded VP9 profile), but it subsamples exactly the
 *  colour edges that make TEXT legible, so a Mac streaming a terminal on
 *  Auto looked soft for a reason the picker never surfaced. `sharper`
 *  therefore buys full chroma at the cost of SW decode — which is the
 *  trade that dial already means everywhere else. Deliberately narrow:
 *  ONLY rung 5, because that rung's encoder is libvpx (profile 1 always
 *  available) and its own guard is `isVp9_444DecodeSupported()`, i.e. it
 *  has already proven this browser decodes profile 1. Rung 3 is
 *  `vp9_qsv`, whose 4:4:4 support is not established — forcing it there
 *  risks failing the encoder open, so it stays 4:2:0 whatever the dial
 *  says. HEVC stays untouched: its Rext 4:4:4 pick is double-gated on a
 *  browser probe AND agent caps precisely because a mismatch is a black
 *  screen, and the auto-rank must not guess at it. */
export function pickAutoTransport(inputs: AutoTransportInputs): {
  transport: Exclude<RcVideoTransport, 'auto' | 'webrtc'> | null
  chromaOverride: string | null
  reason: string
} {
  const t = inputs.agentTransports
  const enc = inputs.agentHwEncoders
  // Transport advertisement, with hw_encoders-derived fallback for agent
  // rows saved before `transports` serialization existed.
  const hasAv1Dc = t.includes('data-channel-av1') || enc.some((e) => e.startsWith('ffmpeg-av1_'))
  const hasHevcDc = t.includes('data-channel-hevc') || enc.some((e) => e.startsWith('ffmpeg-hevc_'))
  const hasVp9Dc = t.includes('data-channel-vp9-444') || enc.includes('libvpx-vp9-444-sw')
  const agentVp9Hw = enc.includes('ffmpeg-vp9_qsv')
  // P2 — transport-advertisement ONLY (no hw_encoders fallback like AV1/HEVC:
  // `ffmpeg-h264_*` entries and the transport shipped in the same release, so
  // there are no older agent rows with the encoder but not the transport).
  const hasH264Dc = t.includes('data-channel-h264')

  // FR-77 — chroma before codec. An explicit 4:4:4 (or Sharper with chroma on
  // Auto) reaches for the one 4:4:4 cell that is hardware on BOTH ends —
  // HEVC Rext — ahead of every 4:2:0 pair, because that is what the dropdown
  // (or the dial) asked for. An explicit 4:4:4 then settles for VP9 profile 1
  // (software encode, software decode) before giving up on full chroma;
  // Sharper-on-Auto does NOT, since the SW rung below already knows how to
  // trade for it. Both gates are the picker's: the agent must have OPENED the
  // cell and this browser must accept the Rext string.
  const want444 = inputs.chromaPref === 'yuv444'
    || (inputs.chromaPref !== 'yuv420' && inputs.priority === 'sharper')
  const force420 = inputs.chromaPref === 'yuv420'
  const hevc444Pair = hasHevcDc
    && inputs.viewerHevcHw
    && inputs.viewerHevcDecodable
    && inputs.viewerHevcRext === true
    && inputs.agentHevc444 === true
  if (want444 && hevc444Pair) {
    return {
      transport: 'data-channel-hevc',
      chromaOverride: 'yuv444',
      reason: 'HEVC 4:4:4: HW Rext encode on agent + HW Rext decode here',
    }
  }
  // FR-77 P3b — an EXPLICIT 4:4:4 keeps reaching for hardware-ENCODED full
  // chroma before the software-encoded libvpx cell: H.264 High 4:4:4 on
  // NVENC, then VP9 profile 1 on vp9_qsv. Both decode in software here, which
  // is why Sharper-on-Auto does not take them (it trades decode for chroma
  // only at the libvpx rung, where nothing is lost).
  if (inputs.chromaPref === 'yuv444' && hasH264Dc && inputs.agentH264_444 === true
    && inputs.viewerH264High444 === true) {
    return {
      transport: 'data-channel-h264',
      chromaOverride: 'yuv444',
      reason: 'H.264 4:4:4: HW High 4:4:4 encode on agent + software decode here',
    }
  }
  if (inputs.chromaPref === 'yuv444' && hasVp9Dc && inputs.agentVp9Hw444 === true
    && inputs.viewerVp9Decodable) {
    return {
      transport: 'data-channel-vp9-444',
      chromaOverride: 'yuv444',
      reason: 'VP9 4:4:4: HW profile-1 encode (vp9_qsv) on agent + software decode here',
    }
  }
  if (inputs.chromaPref === 'yuv444' && hasVp9Dc && inputs.viewerVp9Decodable) {
    return {
      transport: 'data-channel-vp9-444',
      chromaOverride: 'yuv444',
      reason: 'VP9 4:4:4: the only full-chroma cell this pair has (SW encode, SW decode)',
    }
  }

  if (hasAv1Dc && inputs.viewerAv1Hw) {
    return {
      transport: 'data-channel-av1',
      chromaOverride: null,
      reason: 'AV1: HW encode on agent + HW decode here',
    }
  }
  // Both halves required: MC says the DECODE is hardware-smooth, WebCodecs
  // says the worker's configure() will actually be accepted. See the
  // `viewerHevcDecodable` doc — MC alone lies on Edge.
  if (hasHevcDc && inputs.viewerHevcHw && inputs.viewerHevcDecodable) {
    return {
      transport: 'data-channel-hevc',
      chromaOverride: null,
      reason: 'HEVC: HW encode on agent + HW decode here',
    }
  }
  if (hasVp9Dc && agentVp9Hw && inputs.viewerVp9Hw) {
    return {
      transport: 'data-channel-vp9-444',
      chromaOverride: 'yuv420',
      reason: 'VP9 4:2:0: HW encode (vp9_qsv) + HW decode here',
    }
  }
  if (hasH264Dc && inputs.viewerH264Hw) {
    return {
      transport: 'data-channel-h264',
      chromaOverride: null,
      reason: 'H.264-DC: HW encode on agent + HW decode here (beats the SW-encode tier)',
    }
  }
  // The agent's software VP9 was measured too slow on this host: the H.264
  // track (OpenH264, half the cost a frame) serves it better — unless this
  // browser cannot play that track, in which case VP9 is still the only way.
  const vp9SwTooSlow = typeof inputs.agentVp9SwSustainFps === 'number'
    && inputs.agentVp9SwSustainFps < SW_SUSTAIN_PICK_FLOOR_FPS
    && inputs.viewerRtpH264 !== false
  if (hasVp9Dc && inputs.viewerVp9Decodable && vp9SwTooSlow) {
    return {
      transport: null,
      chromaOverride: null,
      reason: `webrtc H.264: this host's software VP9 was measured at ${inputs.agentVp9SwSustainFps} fps even at its smallest size`,
    }
  }
  if (hasVp9Dc && inputs.viewerVp9Decodable) {
    // Sharper => full chroma. Safe here and ONLY here: libvpx always has
    // profile 1, and this rung's own guard IS the profile-1 decode probe.
    // FR-77 — an explicit 4:2:0 in the chroma dropdown overrides the dial.
    if (inputs.priority === 'sharper' && !force420) {
      return {
        transport: 'data-channel-vp9-444',
        chromaOverride: 'yuv444',
        reason: 'VP9 4:4:4: SW encode on agent - Sharper trades HW decode for full-chroma text',
      }
    }
    return {
      transport: 'data-channel-vp9-444',
      chromaOverride: 'yuv420',
      reason: 'VP9 4:2:0: SW encode on agent (capped ≤1920) — no HW×HW codec pair available',
    }
  }
  // #2231 — a browser that decodes VP9 profile 0 but not profile 1 (Firefox's
  // WebCodecs) takes the VP9 DataChannel at 4:2:0 when the RTP track below
  // cannot work for it: no H.264 to decode (a Firefox without OpenH264), so an
  // agent that offers the track only as H.264 has no codec in common with it.
  // A browser that does decode H.264 keeps the track it has always used: this
  // rung rescues the broken case and moves no working one.
  if (hasVp9Dc && inputs.viewerVp9_420Decodable === true && inputs.viewerRtpH264 === false) {
    return {
      transport: 'data-channel-vp9-444',
      chromaOverride: 'yuv420',
      reason: 'VP9 4:2:0: SW encode on agent - this browser decodes VP9 profile 0 only',
    }
  }
  return { transport: null, chromaOverride: null, reason: 'webrtc H.264 fallback' }
}

/** rc.199 — the viewer "Priority" dial (`rc:priority` control message). A
 *  per-session lever that trades resolution sharpness against motion
 *  smoothness; the agent reads it to resolve the relay resolution cap
 *  (balanced = link-physics cap on a relay, sharper = native override / the
 *  "Sharpness" lever, smoother = fewer pixels everywhere). */
export type RcPriority = 'balanced' | 'sharper' | 'smoother'

const PRIORITY_STORAGE_KEY = 'meshharbor-rc-priority'

function readStoredPriority(): RcPriority {
  try {
    const raw = globalThis.localStorage?.getItem(PRIORITY_STORAGE_KEY)
    if (raw === 'balanced' || raw === 'sharper' || raw === 'smoother') return raw
  } catch {
    /* privacy mode → default */
  }
  // 2026-08-02 operator default: Sharper (text fidelity over motion).
  return 'sharper'
}

function persistPriority(p: RcPriority) {
  try {
    globalThis.localStorage?.setItem(PRIORITY_STORAGE_KEY, p)
  } catch {
    /* best-effort — swallow quota / privacy-mode errors */
  }
}

/** loopback-TURN corp-relay (Phase 2; default ON since 2026-08-02 — bedded
 *  in). When on, `connect()` probes the local agent's loopback TURN and, if
 *  present, relays through it. */
const LOCAL_RELAY_STORAGE_KEY = 'meshharbor-rc-local-relay'

function readStoredLocalRelay(): boolean {
  // 2026-08-02 operator default: ON (bedded in since rc.220 agent-side).
  // Explicit off is stored as '0' (persist always writes), so users who
  // turned it off keep their choice.
  try {
    return globalThis.localStorage?.getItem(LOCAL_RELAY_STORAGE_KEY) !== '0'
  } catch {
    return true
  }
}

function persistLocalRelay(on: boolean) {
  try {
    globalThis.localStorage?.setItem(LOCAL_RELAY_STORAGE_KEY, on ? '1' : '0')
  } catch {
    /* best-effort */
  }
}

/** Pure builder for the `rc:priority` control-DC envelope. Exported so the
 *  unit tests can lock the wire shape the agent's `priority::from_wire`
 *  parses. */
export function priorityWireMessage(mode: RcPriority): { t: 'rc:priority'; mode: RcPriority } {
  return { t: 'rc:priority', mode }
}

/** rc.199 — the single "Codec" picker that replaces the four transport
 *  toggle buttons + the codec-override + VP9-chroma dropdowns. Each choice
 *  maps to a full (transport, chroma, preferredCodec, renderPath) tuple so the
 *  picker fully determines the previously-scattered controls. */
export type RcCodecChoice = (typeof RC_CODEC_CHOICES)[number]

export interface CodecChoiceSettings {
  videoTransport: RcVideoTransport
  chroma: Vp9ChromaPref
  preferredCodec: RcPreferredCodec | null
  renderPath: RcRenderPath
}

/** Map a Codec-picker choice to the underlying settings. Pure + exported so
 *  the tests lock it. `renderPath` is auto-managed here (this is what lets us
 *  drop the old standalone WebCodecs toggle): everything uses the low-latency
 *  WebCodecs path. The DC transports decode via the worker→canvas regardless
 *  of `renderPath`, so setting it for them is harmless and keeps the mapping
 *  total. `setRenderPath` clamps `webcodecs`→`video` on browsers without
 *  WebCodecs.
 *
 *  P2 — the explicit H.264 choice now maps to `data-channel-h264` (the same
 *  reliable-DC + WebCodecs pipeline as the other three codecs; connect()
 *  falls back to the legacy RTP track when the agent doesn't advertise it or
 *  this browser rejects Annex-B avc1). `opts.h264Rtp` (localStorage
 *  `meshharbor-rc-h264-rtp=1`, threaded by the caller to keep this pure)
 *  restores the legacy RTP + `<video>` mapping outright. */
export function codecChoiceToSettings(
  choice: RcCodecChoice,
  opts?: { h264Rtp?: boolean },
): CodecChoiceSettings {
  switch (choice) {
    case 'av1':
      return { videoTransport: 'data-channel-av1', chroma: 'auto', preferredCodec: null, renderPath: 'webcodecs' }
    case 'hevc':
      return { videoTransport: 'data-channel-hevc', chroma: 'auto', preferredCodec: null, renderPath: 'webcodecs' }
    case 'hevc-444':
      // P7 — HEVC Rext 4:4:4 (hevc_nvenc + Chrome Rext decode; kills
      // ClearType chroma fringing on the HW pipeline). connect() gates on
      // BOTH ends and silently falls back to 4:2:0 HEVC when either lacks
      // Rext.
      return {
        videoTransport: 'data-channel-hevc',
        chroma: 'yuv444',
        preferredCodec: null,
        renderPath: 'webcodecs',
      }
    case 'vp9-444':
      return {
        videoTransport: 'data-channel-vp9-444',
        chroma: 'yuv444',
        preferredCodec: null,
        renderPath: 'webcodecs',
      }
    case 'vp9-420':
      return {
        videoTransport: 'data-channel-vp9-444',
        chroma: 'yuv420',
        preferredCodec: null,
        renderPath: 'webcodecs',
      }
    case 'vp9':
      // FR-77 — VP9 with chroma "Auto": connect() resolves the chroma from
      // the Priority dial (`resolveChroma`), so this is the one VP9 choice
      // that follows the dial instead of pinning a profile.
      return {
        videoTransport: 'data-channel-vp9-444',
        chroma: 'auto',
        preferredCodec: null,
        renderPath: 'webcodecs',
      }
    case 'auto-444':
      // FR-77 — codec "Auto" + chroma 4:4:4: the auto-rank tries the 4:4:4
      // cells first (HEVC Rext on a HW×HW pair, then VP9 profile 1) and
      // falls back to the normal rank when this pair has none.
      return { videoTransport: 'auto', chroma: 'yuv444', preferredCodec: null, renderPath: 'webcodecs' }
    case 'auto-420':
      // FR-77 — codec "Auto" + chroma 4:2:0: the normal rank, with the
      // libvpx rung pinned to profile 0 whatever the Priority dial says.
      return { videoTransport: 'auto', chroma: 'yuv420', preferredCodec: null, renderPath: 'webcodecs' }
    case 'h264-444':
      return {
        videoTransport: 'data-channel-h264',
        chroma: 'yuv444',
        preferredCodec: 'h264',
        renderPath: 'webcodecs',
      }
    case 'h264':
      if (opts?.h264Rtp) {
        return { videoTransport: 'webrtc', chroma: 'auto', preferredCodec: 'h264', renderPath: 'video' }
      }
      return {
        videoTransport: 'data-channel-h264',
        chroma: 'auto',
        preferredCodec: 'h264',
        renderPath: 'webcodecs',
      }
    case 'auto':
    default:
      return { videoTransport: 'auto', chroma: 'auto', preferredCodec: null, renderPath: 'webcodecs' }
  }
}

/** Reverse of `codecChoiceToSettings` (for the picker's displayed value): map
 *  the stored transport + chroma back to a choice. A `data-channel-vp9-444`
 *  transport reads as 4:4:4 only when the chroma is explicitly `yuv444`;
 *  otherwise (incl. the legacy `auto`) it reads as the 4:2:0 efficient choice.
 *  Pure + exported for the round-trip test. */
export function settingsToCodecChoice(
  transport: RcVideoTransport,
  chroma: Vp9ChromaPref,
): RcCodecChoice {
  switch (transport) {
    case 'data-channel-av1':
      return 'av1'
    case 'data-channel-hevc':
      // P7 — an explicit yuv444 chroma on the HEVC transport is the Rext
      // pick; everything else (incl. the legacy 'auto') reads as plain HEVC.
      return chroma === 'yuv444' ? 'hevc-444' : 'hevc'
    case 'data-channel-vp9-444':
      // FR-77 — an explicit chroma keeps its VP9 profile; `auto` is the
      // dial-following `vp9` choice (it used to read as 4:2:0, which hid that
      // the agent's default for an unstated chroma is profile 1).
      return chroma === 'yuv444' ? 'vp9-444' : chroma === 'yuv420' ? 'vp9-420' : 'vp9'
    case 'data-channel-h264':
      return chroma === 'yuv444' ? 'h264-444' : 'h264'
    case 'webrtc':
      return 'h264'
    case 'auto':
    default:
      // FR-77 — codec Auto remembers an explicit chroma.
      return chroma === 'yuv444' ? 'auto-444' : chroma === 'yuv420' ? 'auto-420' : 'auto'
  }
}

/** loopback-TURN corp-relay (Phase 2 — plan
 *  `~/.claude/plans/meshharbor-loopback-turn-corp-relay.md`). The corp host's
 *  local enrolled agent hosts a TURN server (`tunnel-core::transport::
 *  turn_host::LocalTurnHost`) + a loopback HTTP endpoint that returns this
 *  descriptor. The browser — loopback is never firewall-blocked, unlike its
 *  direct/coturn UDP — probes the endpoint, uses `turn:127.0.0.1:{turn_port}`
 *  as an ICE server, AND forwards the whole descriptor to the server so the Hub
 *  adds `turn:{overlay_ip}:{turn_port}` to the REMOTE agent's ICE servers. The
 *  media then relays through the local agent's overlay (WFP-permitted) instead
 *  of the capped far coturn. */
export interface LocalRelayDescriptor {
  turn_port: number
  overlay_ip: string
  username: string
  credential: string
  /** FR-121 — the local agent's id: which mesh node (and zone) this
   *  browser sits on. Absent from an older agent. */
  agent_id?: string
}

/** Primary loopback port the agent serves its descriptor + clipboard
 *  bridge on. The browser probes `http://127.0.0.1:{port}/rc-local-turn`
 *  (+ `/rc-clipboard`); no response (no local agent, feature off,
 *  Private-Network-Access blocked, timeout) makes the probe a graceful
 *  no-op. */
export const LOCAL_RELAY_PROBE_PORT = 47989
/** Candidate discovery ports, two bands. A host can run MORE THAN ONE
 *  agent (Windows + WSL under mirrored networking, sharing the Windows
 *  loopback), so the browser probes a range not a single port. The
 *  FALLBACK band (`41989+`) covers hosts whose Hyper-V/WSL/HNS
 *  reservations swallow the whole primary band (`47989+` sits at the
 *  edge of that reservation zone; the fallback lives well below it).
 *  First match wins. MUST match the agent's `PROBE_PORT` +
 *  `PROBE_PORT_FALLBACK` + `PROBE_PORT_BAND` in `rc_local_turn.rs`. */
export const LOCAL_RELAY_PROBE_PORTS = [
  47989, 47990, 47991, 47992, 47993, 41989, 41990, 41991, 41992, 41993,
]

/** Validate an untrusted JSON blob from the loopback probe into a
 *  [`LocalRelayDescriptor`], or `null`. Pure + exported for tests. */
export function parseLocalRelayDescriptor(raw: unknown): LocalRelayDescriptor | null {
  if (raw === null || typeof raw !== 'object') return null
  const o = raw as Record<string, unknown>
  const { turn_port, overlay_ip, username, credential } = o
  if (
    typeof turn_port !== 'number' ||
    !Number.isInteger(turn_port) ||
    turn_port <= 0 ||
    turn_port > 65535 ||
    typeof overlay_ip !== 'string' ||
    overlay_ip.length === 0 ||
    typeof username !== 'string' ||
    typeof credential !== 'string'
  ) {
    return null
  }
  const agentId = typeof o.agent_id === 'string' && o.agent_id.length > 0 ? o.agent_id : undefined
  return agentId
    ? { turn_port, overlay_ip, username, credential, agent_id: agentId }
    : { turn_port, overlay_ip, username, credential }
}

/** FR-121 — one probe per minute at most: every connect asks, and the zone
 *  route needs the answer before the request, so a page with no local agent
 *  pays the probe's wait once, not on every reconnect. */
let localRelayProbeCache: { at: number; desc: Promise<LocalRelayDescriptor | null> } | null = null
export function probeLocalRelayCached(now = Date.now()): Promise<LocalRelayDescriptor | null> {
  if (!localRelayProbeCache || now - localRelayProbeCache.at > 60_000) {
    localRelayProbeCache = { at: now, desc: probeLocalRelay() }
  }
  return localRelayProbeCache.desc
}

/** FR-121 — what the viewer does with `rc:ready`'s `zone_route`. Under
 *  zones the hub settles the route only at the offer and passes on just the
 *  candidates it allows (on `mesh`, the two ends' relays inside the mesh), so
 *  the viewer needs one thing: its local agent's relay among its servers,
 *  whenever it has one. Without a local agent nothing can be added, and a
 *  cross-zone session can then only fail (`ZONE_REQUIRES_MESH_CONTROLLER`).
 *  Pure + exported for tests. */
export function zoneRoutePlan(
  zoneRoute: unknown,
  desc: LocalRelayDescriptor | null,
): 'none' | 'add_local_relay' | 'no_local_agent' {
  if (zoneRoute === undefined || zoneRoute === null) return 'none'
  return desc ? 'add_local_relay' : 'no_local_agent'
}

/** FR-121 — neutral token for a session the zones route through the mesh
 *  when this browser is on no mesh node. Translated via `rcSays`. */
export const ZONE_REQUIRES_MESH_CONTROLLER = 'zone requires mesh controller'

/** FR-121 — neutral token when the browser itself kept the page from reaching
 *  this machine's MeshHarbor (Chrome's Local Network Access permission).
 *  Translated via `rcSays`. */
export const ZONE_NEEDS_LOCAL_ACCESS = 'zone needs local access'

/** FR-121 — Chrome's Local Network Access permission for this page to reach
 *  the loopback agent: `denied` makes every probe fail at once, `prompt`
 *  means the first probe raises the browser's own question. `unknown` where
 *  the browser has no such permission (no gate). Field (2026-11-19, Chrome
 *  156): an unanswered prompt blocked the probe, so the hub never learned the
 *  controller's mesh node. */
export async function localNetworkPermission(): Promise<'granted' | 'prompt' | 'denied' | 'unknown'> {
  const perms = (globalThis.navigator as Navigator | undefined)?.permissions
  if (!perms?.query) return 'unknown'
  for (const name of ['loopback-network', 'local-network-access']) {
    try {
      const st = await perms.query({ name } as unknown as PermissionDescriptor)
      if (st.state === 'granted' || st.state === 'prompt' || st.state === 'denied') return st.state
    } catch {
      // This browser does not know the name; try the next.
    }
  }
  return 'unknown'
}


/** FR-121 — how long a probe may wait while the browser asks the person for
 *  Local Network Access: long enough to answer, short of the probe cache. */
export const LOCAL_RELAY_PERMISSION_WAIT_MS = 55_000

/** Discover any enrolled local agent's loopback TURN endpoint. */
export async function probeLocalRelay(): Promise<LocalRelayDescriptor | null> {
  // FR-121 — Chrome's Local Network Access: refused means no probe can pass;
  // not yet asked means the first request raises the browser's question, and
  // the probe waits for the answer instead of aborting under it (nothing
  // waits on the probe: a late answer serves the next attempt via the cache).
  const permission = await localNetworkPermission()
  if (permission === 'denied') return null
  const waitMs = permission === 'prompt' ? LOCAL_RELAY_PERMISSION_WAIT_MS : 800
  // Silent ports share one startup wait instead of ten consecutive timeouts.
  const controllers = LOCAL_RELAY_PROBE_PORTS.map(() => new AbortController())
  try {
    return await Promise.any(LOCAL_RELAY_PROBE_PORTS.map(async (port, index) => {
      const ctl = controllers[index]
      const timer = setTimeout(() => ctl.abort(), waitMs)
      try {
        // `targetAddressSpace` declares the loopback request the way Local
        // Network Access expects it (ignored by browsers without the gate).
        const init = { signal: ctl.signal, targetAddressSpace: 'loopback' } as RequestInit
        const res = await fetch(`http://127.0.0.1:${port}/rc-local-turn`, init)
        const desc = res.ok ? parseLocalRelayDescriptor(await res.json()) : null
        if (!desc) throw new Error('No valid local relay on this port')
        return desc
      } finally {
        clearTimeout(timer)
      }
    }))
  } catch {
    return null
  } finally {
    for (const ctl of controllers) ctl.abort()
  }
}

/** 2026-07-24 decode-stall A/B — experimental override for the DC decode
 *  workers' `VideoDecoder.hardwareAcceleration`. localStorage
 *  `meshharbor-rc-decode-pref`: `'software'` | `'hardware'` | unset
 *  (`no-preference`, today's behaviour). Field context: DEVBOX viewing WINHOST-A
 *  hits 3-5 s mid-session decoder stalls (Mbps > 0, decoded fps → 0, then a
 *  catch-up burst) on BOTH HEVC and VP9 with the agent proven healthy —
 *  suspect Chrome's GPU-process decode on the hybrid-GPU laptop. Setting
 *  `'software'` A/Bs that theory on VP9/AV1 (HEVC has no SW decoder in
 *  Chromium — prefer-software there fails configure() and the existing
 *  fallback path takes over). Pure + exported for tests. */
export function storedDecodePref(): 'prefer-software' | 'prefer-hardware' | 'no-preference' {
  try {
    const raw = globalThis.localStorage?.getItem('meshharbor-rc-decode-pref')
    if (raw === 'software') return 'prefer-software'
    if (raw === 'hardware') return 'prefer-hardware'
  } catch {
    /* privacy mode → default */
  }
  return 'no-preference'
}

/** The browser's ICE-server entry for the loopback TURN (dialled over loopback,
 *  never firewalled). Pure + exported for tests. */
export function localRelayIceServer(desc: LocalRelayDescriptor): IceServer {
  return {
    urls: [`turn:127.0.0.1:${desc.turn_port}`],
    username: desc.username,
    credential: desc.credential,
  }
}

/** rc.44 — clipboard chunking constants. The single-envelope
 *  `clipboard:write` shape sent a `text` field unbounded by length;
 *  on payloads >~50 KB this hit webrtc-rs's SCTP `max_message_size=
 *  65536` default and threw `failed to handle_inbound: ErrChunk`,
 *  killing the data channel + session (field repro 2026-05-19,
 *  sessions dying every 1-2 min). The chunked variants cap each
 *  envelope at [`CLIPBOARD_CHUNK_BYTES`] to stay comfortably under
 *  the SCTP ceiling. Total payload capped at [`CLIPBOARD_MAX_BYTES`]
 *  (1 MB) on both sides; the agent rejects oversized writes via
 *  `clipboard:error`. */
export const CLIPBOARD_CHUNK_BYTES = 14 * 1024
export const CLIPBOARD_MAX_BYTES = 1024 * 1024
/** Below this UTF-8 byte length the single-envelope `clipboard:write`
 *  shape is used for back-compat with rc.43-and-older agents that
 *  don't know the chunked variant. Above this, the browser switches
 *  to `clipboard:write-chunk`. */
export const CLIPBOARD_SINGLE_ENVELOPE_THRESHOLD_BYTES = 12 * 1024

/** UTF-8-byte-aware chunker for clipboard payloads. Splits `text`
 *  into substrings each of at most [`CLIPBOARD_CHUNK_BYTES`] when
 *  encoded as UTF-8, while preserving codepoint boundaries so a
 *  consumer that simply concatenates the chunks reproduces the
 *  original text. Mirrors the agent's `clipboard::split_into_chunks`
 *  in Rust. Exported for tests; the locked invariant is
 *  `chunks.join('') === text` regardless of input content. */
export function chunkClipboardText(text: string): string[] {
  const enc = new TextEncoder()
  const dec = new TextDecoder('utf-8', { fatal: true })
  const bytes = enc.encode(text)
  if (bytes.length === 0) return ['']
  if (bytes.length <= CLIPBOARD_CHUNK_BYTES) return [text]
  const out: string[] = []
  let cursor = 0
  while (cursor < bytes.length) {
    let end = Math.min(cursor + CLIPBOARD_CHUNK_BYTES, bytes.length)
    // UTF-8 continuation bytes match 10xxxxxx (0x80..0xBF). Walk
    // back past any partial multi-byte sequence so each slice is a
    // valid standalone UTF-8 string.
    while (end > cursor && end < bytes.length && (bytes[end] & 0xc0) === 0x80) {
      end -= 1
    }
    out.push(dec.decode(bytes.subarray(cursor, end)))
    cursor = end
  }
  return out
}

/** Send a clipboard write over the supplied DC. Below
 *  [`CLIPBOARD_SINGLE_ENVELOPE_THRESHOLD_BYTES`] uses the legacy
 *  single-envelope `clipboard:write` for back-compat with older
 *  agents; above, splits into `clipboard:write-chunk` envelopes
 *  carrying a shared transaction id. Caller owns try/catch — this
 *  function may throw if the DC closes mid-burst.
 *
 *  v2 — every envelope (single included) now carries an `id`; v2
 *  agents reply `clipboard:write-ack {id}` once the OS clipboard
 *  write completes, which the caller can await via
 *  `awaitClipboardAck` to gate a deferred Ctrl+V. Old agents ignore
 *  the unknown field (no `deny_unknown_fields` on their serde enum).
 *  The text goes on the wire RAW — never canonicalized — because v1
 *  agents write it to the OS clipboard verbatim (stripping CRLF here
 *  would regress Windows-host pastes through them; v2 agents
 *  normalize server-side). Returns the envelope count + the id. */
export function sendClipboardWriteOverDc(
  ch: RTCDataChannel,
  text: string,
): { envelopes: number; id: string } {
  const enc = new TextEncoder()
  const byteLen = enc.encode(text).length
  const id =
    'cb-' +
    Date.now().toString(36) +
    '-' +
    Math.random().toString(36).slice(2, 10)
  if (byteLen <= CLIPBOARD_SINGLE_ENVELOPE_THRESHOLD_BYTES) {
    ch.send(JSON.stringify({ t: 'clipboard:write', text, id }))
    return { envelopes: 1, id }
  }
  // Truncate at the 1 MB cap; warn so the user knows. The agent
  // rejects oversized writes anyway via `clipboard:error`, but
  // truncating browser-side avoids the network round-trip + saves
  // sending 1 MB+ over the DC just to be told no.
  let payload = text
  if (byteLen > CLIPBOARD_MAX_BYTES) {
    // Walk back from CLIPBOARD_MAX_BYTES to a codepoint boundary.
    const bytes = enc.encode(text)
    let end = CLIPBOARD_MAX_BYTES
    while (end > 0 && (bytes[end] & 0xc0) === 0x80) end -= 1
    payload = new TextDecoder('utf-8').decode(bytes.subarray(0, end))
    // eslint-disable-next-line no-console
    console.warn(
      `[rc] clipboard:write truncated from ${byteLen}B to ${end}B — agent rejects payloads above ${CLIPBOARD_MAX_BYTES}B`,
    )
  }
  const chunks = chunkClipboardText(payload)
  chunks.forEach((chunk, i) => {
    ch.send(
      JSON.stringify({
        t: 'clipboard:write-chunk',
        id,
        seq: i,
        text: chunk,
        last: i + 1 === chunks.length,
      }),
    )
  })
  return { envelopes: chunks.length, id }
}

// ── Clipboard protocol v2: auto-sync helpers ────────────────────────────────

/** Hard cap on a PNG clipboard image on the wire, both directions.
 *  Mirrors the agent's `CLIPBOARD_IMAGE_MAX_BYTES`. */
export const CLIPBOARD_IMAGE_MAX_BYTES = 8 * 1024 * 1024
/** Binary frame size for browser → agent image sends. Matches the
 *  files-DC upload pump: webrtc-rs's inbound SCTP `max_message_size`
 *  is 65536 and 64 KiB frames sat exactly on the boundary, so 16 KiB.
 *  (The agent sends 64 KiB frames the other way — Chrome's inbound
 *  cap is 256 KiB.) */
export const CLIPBOARD_IMG_FRAME_BYTES = 16 * 1024
/** How long the deferred Ctrl+V waits for `clipboard:write-ack`
 *  before flushing anyway (agent wedged / reply lost). */
export const CLIPBOARD_ACK_TIMEOUT_MS = 1000
/** Focused-tab polling cadence for local→remote text sync. Chrome has
 *  no `clipboardchange` event in stable, so change detection is
 *  focus/visibility triggers + this poll. Text-only — image reads are
 *  event-driven (focus/paste) to avoid hashing megabytes per tick. */
export const CLIPBOARD_SYNC_POLL_MS = 2000
/** Throttle between consecutive local→remote sync attempts. */
const CLIPBOARD_SYNC_MIN_INTERVAL_MS = 300

/** Whether a session's EFFECTIVE grant (`rc:session.created.permissions`)
 *  lets clipboard content cross, in either direction. Exact tokens: a newer
 *  bit that merely contains the name is not CLIPBOARD. A grant the server did
 *  not report (pre-P3) is the request, which always asks for CLIPBOARD — the
 *  rule `inputGranted` follows for INPUT. */
export function grantAllowsClipboard(permissions: unknown): boolean {
  return (
    typeof permissions !== 'string' ||
    permissions.split('|').some((p) => p.trim() === 'CLIPBOARD')
  )
}

/** Close and forget the `clipboard` channel of a session whose grant does not
 *  allow it — FR-52's outsider gets `VIEW | INPUT` by default.
 *
 *  The channels are made in `connect()`, BEFORE the session request goes out,
 *  so this one exists before anyone knows the grant; but `rc:session.created`
 *  lands before the offer is even created, so it is dropped before it is ever
 *  negotiated. Every path that moves clipboard content needs it OPEN — the
 *  auto-sync that reads this machine's clipboard while the tab has focus, the
 *  subscription through which the device writes to it, the toolbar's
 *  send/get — so none of them can run. Before this, a session the device
 *  refused clipboard to still READ the controller's clipboard and sent every
 *  change to the device, which answered each with an error.
 *
 *  Returns whether a channel was dropped. */
export function dropClipboardChannel(channels: Record<string, RTCDataChannel>): boolean {
  const ch = channels.clipboard
  if (!ch) return false
  delete channels.clipboard
  try {
    ch.close()
  } catch {
    /* already closing */
  }
  return true
}

/** Canonicalize text for HASHING (CRLF / lone CR → LF). Never applied
 *  to outbound wire text — see [`sendClipboardWriteOverDc`]. Both
 *  sides of the echo gate hash this canonical form; the agent's
 *  `host_to_wire` produces the same bytes. */
export function normalizeClipboardText(text: string): string {
  if (!text.includes('\r')) return text
  return text.replace(/\r\n/g, '\n').replace(/\r/g, '\n')
}

/** FNV-1a 64 over raw bytes, as a 16-hex-digit string. Locks the same
 *  published vectors as the agent's `clipboard::fnv1a64` — echo
 *  suppression silently breaks if either side drifts. */
export function hashClipboardBytes(bytes: Uint8Array): string {
  let h = 0xcbf29ce484222325n
  const prime = 0x100000001b3n
  const mask = 0xffffffffffffffffn
  for (let i = 0; i < bytes.length; i++) {
    h ^= BigInt(bytes[i])
    h = (h * prime) & mask
  }
  return h.toString(16).padStart(16, '0')
}

/** Hash text content for the echo gate: canonicalize, then FNV-1a 64
 *  over the UTF-8 bytes. */
export function hashClipboardText(text: string): string {
  return hashClipboardBytes(new TextEncoder().encode(normalizeClipboardText(text)))
}

/** Echo-suppression gate for bidirectional auto-sync. Remembers the
 *  hash of the last content APPLIED locally (came from the remote)
 *  and the last content PUSHED to the remote; either one re-surfacing
 *  as a local "change" is an echo and must not be re-pushed — else
 *  remote-change → local-write → local-"change" → push-back loops
 *  forever. The agent holds the mirror-image gate (`SelfMarks`). */
export interface ClipboardEchoGate {
  recordApplied(hash: string): void
  recordPushed(hash: string): void
  /** True when the hash matches either remembered side. */
  knows(hash: string): boolean
  /** True when the content is new to the gate (and non-empty). */
  shouldPush(hash: string): boolean
  reset(): void
}

export function createClipboardEchoGate(): ClipboardEchoGate {
  // Small rings, not single slots: one clipboard state can surface as
  // SEVERAL hashes (v2.1 — an html payload is seen as its combined
  // html+text hash by rich reads and as its plain-text-alt hash by
  // readText polling; both must be remembered or the poll re-pushes
  // the alt forever). 4 is plenty: a state contributes ≤2 hashes and
  // anything older refers to overwritten clipboard content.
  const MAX = 4
  const applied: string[] = []
  const pushed: string[] = []
  const remember = (list: string[], hash: string) => {
    if (hash === '') return
    const i = list.indexOf(hash)
    if (i !== -1) list.splice(i, 1)
    list.push(hash)
    if (list.length > MAX) list.shift()
  }
  return {
    recordApplied(hash: string) {
      remember(applied, hash)
    },
    recordPushed(hash: string) {
      remember(pushed, hash)
    },
    knows(hash: string) {
      return hash !== '' && (applied.includes(hash) || pushed.includes(hash))
    },
    shouldPush(hash: string) {
      return hash !== '' && !applied.includes(hash) && !pushed.includes(hash)
    },
    reset() {
      applied.length = 0
      pushed.length = 0
    },
  }
}

/** Tracks which HID key codes and pointer buttons this viewer has told the
 *  host to PRESS but not yet RELEASE. When the window blurs mid-chord
 *  (alt-tab: AltLeft + Tab go down, focus leaves, the matching keyups never
 *  fire), the host was left with a physically held Alt — every following
 *  keystroke became an Alt-accelerator ("typing is dead" until some chord
 *  happened to release Alt; the field-reported alt+shift 'fix' worked only
 *  because it ends in a real AltLeft keyup). `releaseAll()` drains what the
 *  caller must send as up-events. Applies under Keyboard Lock too: with the
 *  lock active alt-tab is swallowed (no blur, tracker stays idle), and a
 *  blur that DOES fire under lock is an OS-level steal (secure desktop) —
 *  exactly a stuck-modifier scenario, so releasing is correct there as well.
 *  Pure and exported for vitest. */
export interface HeldInputTracker {
  key(code: number, down: boolean): void
  button(btn: string, down: boolean): void
  /** Held codes/buttons in press order; clears the tracker. */
  releaseAll(): { keys: number[]; buttons: string[] }
  /** FR-109 — held pointer buttons only, in press order; held keys stay.
   *  Leaving Pointer Lock lets go of the mouse, not of a chord. */
  releaseButtons(): string[]
  size(): number
  /** Whether the host was sent this key's press and not yet its release. */
  hasKey(code: number): boolean
  /** Whether the host was sent this mouse button's press and not yet its release. */
  hasButton(btn: string): boolean
  /** Whether any mouse button is currently tracked as held down. */
  hasAnyButton(): boolean
}

export interface LocalIceOutbox {
  /** Called from `pc.onicecandidate`: drops when `sessionId` is empty or
   *  `candidate` is null; buffers into `pendingLocalIce` while `offerSent`
   *  is false (between `setLocalDescription(offer)` and `ws.sendRaw(offerFrame)`),
   *  and sends `rc:ice` immediately once `offerSent` is true. */
  onCandidate(
    sessionId: string | null | undefined,
    candidate: RTCIceCandidateInit | null | undefined,
  ): void
  /** Called immediately after `ws.sendRaw(offerFrame)`: sets `offerSent = true`
   *  and flushes any buffered local ICE candidates in FIFO order. */
  markOfferSentAndFlush(sessionId: string | null | undefined): void
  /** Called on offer failure, `teardown()`, or a new connect attempt: resets
   *  `offerSent = false` and discards any buffered candidates. */
  reset(): void
  isOfferSent(): boolean
  pendingCount(): number
}

export function createLocalIceOutbox(
  sendRaw: (msg: Record<string, unknown>) => void,
): LocalIceOutbox {
  const pendingLocalIce: RTCIceCandidateInit[] = []
  let offerSent = false
  return {
    onCandidate(sessionId, candidate) {
      if (!sessionId || !candidate) return
      if (!offerSent) {
        pendingLocalIce.push(candidate)
        return
      }
      sendRaw({
        t: 'rc:ice',
        session_id: sessionId,
        candidate,
      })
    },
    markOfferSentAndFlush(sessionId) {
      offerSent = true
      const queued = pendingLocalIce.splice(0)
      if (!sessionId) return
      for (const candidate of queued) {
        sendRaw({
          t: 'rc:ice',
          session_id: sessionId,
          candidate,
        })
      }
    },
    reset() {
      offerSent = false
      pendingLocalIce.length = 0
    },
    isOfferSent() {
      return offerSent
    },
    pendingCount() {
      return pendingLocalIce.length
    },
  }
}

export function createHeldInputTracker(): HeldInputTracker {
  const keys = new Set<number>()
  const buttons = new Set<string>()
  return {
    key(code: number, down: boolean) {
      if (down) keys.add(code)
      else keys.delete(code)
    },
    button(btn: string, down: boolean) {
      if (down) buttons.add(btn)
      else buttons.delete(btn)
    },
    releaseAll() {
      const out = { keys: [...keys], buttons: [...buttons] }
      keys.clear()
      buttons.clear()
      return out
    },
    releaseButtons() {
      const out = [...buttons]
      buttons.clear()
      return out
    },
    size() {
      return keys.size + buttons.size
    },
    hasKey(code: number) {
      return keys.has(code)
    },
    hasButton(btn: string) {
      return buttons.has(btn)
    },
    hasAnyButton() {
      return buttons.size > 0
    },
  }
}

/** MeshHarbor — a text field of the viewer's OWN page: the remote-file
 *  browser's path box, a dialog's input, a select. What is typed there is
 *  the operator's, for that field, and must never also reach the host — the
 *  window-level capture handler used to forward every key wherever focus was,
 *  so a path typed into the file browser was typed into the host's focused
 *  window too (field, 2026-11-20: an Enter reached Explorer on a Windows host),
 *  and Tab/Backspace were swallowed by the field's own preventDefault. The
 *  mobile keyboard's capture textarea is the one editable element whose keys
 *  ARE meant for the host. */
function isMobileKeyboardCapture(target: EventTarget | null): boolean {
  const el = target as HTMLElement | null
  return !!el?.classList?.contains('mobile-keyboard-capture')
}

export function isLocalTextField(target: EventTarget | null): boolean {
  const el = target as HTMLElement | null
  if (!el || typeof el.tagName !== 'string') return false
  if (el.classList?.contains('mobile-keyboard-capture')) return false
  const tag = el.tagName.toUpperCase()
  if (tag === 'TEXTAREA' || tag === 'SELECT') return true
  if (tag === 'INPUT') {
    const type = ((el as HTMLInputElement).type || 'text').toLowerCase()
    return !NON_TEXT_INPUT_TYPES.has(type)
  }
  return el.isContentEditable === true
}

/** `<input>` types with no text to type into: a key there is not typing. */
const NON_TEXT_INPUT_TYPES = new Set([
  'button',
  'checkbox',
  'color',
  'file',
  'image',
  'radio',
  'range',
  'reset',
  'submit',
])

/** Build the wire frames for one browser → agent image transfer:
 *  a `clipboard:img-begin` JSON header, ≤16 KiB binary PNG frames,
 *  and the `clipboard:img-end` trailer, all sharing one id. Exported
 *  for tests — the locked invariants are frame size ≤
 *  [`CLIPBOARD_IMG_FRAME_BYTES`], total bytes preserved, and the
 *  begin/end shapes the agent's `ClipboardIncoming` parses. */
export function buildClipboardImageFrames(
  png: Uint8Array<ArrayBuffer>,
  w: number,
  h: number,
): { id: string; begin: string; frames: Uint8Array<ArrayBuffer>[]; end: string } {
  const id =
    'cb-img-' +
    Date.now().toString(36) +
    '-' +
    Math.random().toString(36).slice(2, 10)
  const frames: Uint8Array<ArrayBuffer>[] = []
  for (let off = 0; off < png.length; off += CLIPBOARD_IMG_FRAME_BYTES) {
    frames.push(png.subarray(off, Math.min(off + CLIPBOARD_IMG_FRAME_BYTES, png.length)))
  }
  return {
    id,
    begin: JSON.stringify({
      t: 'clipboard:img-begin',
      id,
      w,
      h,
      bytes: png.length,
      format: 'png',
    }),
    frames,
    end: JSON.stringify({ t: 'clipboard:img-end', id }),
  }
}

/** v2.1 — cap on an html+text clipboard payload on the wire, both
 *  directions. Mirrors the agent's `CLIPBOARD_HTML_MAX_BYTES`. */
export const CLIPBOARD_HTML_MAX_BYTES = 4 * 1024 * 1024

/** v2.1 — combined echo-gate hash for html clipboard content: FNV over
 *  html bytes + 0x1F separator + canonical text bytes (mirrors the
 *  agent's `html_event_hash` construction; each side hashes its own
 *  reads, so only per-side self-consistency is load-bearing). */
export function hashClipboardHtml(html: string, text: string): string {
  const enc = new TextEncoder()
  const h = enc.encode(html)
  const t = enc.encode(normalizeClipboardText(text))
  const combined = new Uint8Array(h.length + 1 + t.length)
  combined.set(h, 0)
  combined[h.length] = 0x1f
  combined.set(t, h.length + 1)
  return hashClipboardBytes(combined)
}

/** v2.1 — build the wire frames for one browser → agent html transfer:
 *  `clipboard:html-begin` header, ≤16 KiB binary frames (html UTF-8
 *  bytes then the plain-text alt), `clipboard:html-end` trailer, one
 *  shared id. Returns null when the combined payload exceeds the cap.
 *  Exported for tests. */
export function buildClipboardHtmlFrames(
  html: string,
  text: string,
): { id: string; begin: string; frames: Uint8Array<ArrayBuffer>[]; end: string } | null {
  const enc = new TextEncoder()
  const htmlBytes = enc.encode(html)
  const textBytes = enc.encode(text)
  if (htmlBytes.length === 0 || htmlBytes.length + textBytes.length > CLIPBOARD_HTML_MAX_BYTES) {
    return null
  }
  const combined = new Uint8Array(htmlBytes.length + textBytes.length)
  combined.set(htmlBytes, 0)
  combined.set(textBytes, htmlBytes.length)
  const id =
    'cb-html-' +
    Date.now().toString(36) +
    '-' +
    Math.random().toString(36).slice(2, 10)
  const frames: Uint8Array<ArrayBuffer>[] = []
  for (let off = 0; off < combined.length; off += CLIPBOARD_IMG_FRAME_BYTES) {
    frames.push(combined.subarray(off, Math.min(off + CLIPBOARD_IMG_FRAME_BYTES, combined.length)))
  }
  return {
    id,
    begin: JSON.stringify({
      t: 'clipboard:html-begin',
      id,
      html_bytes: htmlBytes.length,
      text_bytes: textBytes.length,
    }),
    frames,
    end: JSON.stringify({ t: 'clipboard:html-end', id }),
  }
}

/** v2.2 — cap on a NATIVE clipboard payload (RTF + html + text) on
 *  the wire and through the bridge. Mirrors the agent's
 *  `CLIPBOARD_NATIVE_MAX_BYTES`. RTF hex-encodes embedded images at
 *  ~2× their binary size, so real documents run to megabytes. */
export const CLIPBOARD_NATIVE_MAX_BYTES = 16 * 1024 * 1024

/** v2.2 — the loopback clipboard bridge on the VIEWER machine's own
 *  agent (same fixed port as the TURN probe; the `/rc-clipboard`
 *  routes are the bridge half). Only an enrolled local agent with the
 *  clipboard feature answers; everything else times out → graceful
 *  fallback to the browser-reachable lanes. */
export function clipboardBridgeUrl(port: number): string {
  return `http://127.0.0.1:${port}/rc-clipboard`
}

/** Uint8Array → base64 (chunked — a spread over megabytes of bytes
 *  blows the arg-count/stack limit). Inverse of [`base64ToBytes`].
 *  Exported for tests. */
export function bytesToBase64(bytes: Uint8Array): string {
  let bin = ''
  const CHUNK = 0x8000
  for (let i = 0; i < bytes.length; i += CHUNK) {
    bin += String.fromCharCode(...bytes.subarray(i, Math.min(i + CHUNK, bytes.length)))
  }
  return btoa(bin)
}

/** v2.2 — validate an untrusted bridge GET body into the native
 *  payload shape. Pure + exported for tests. */
export function parseNativeClipPayload(
  raw: unknown,
): { rtf: Uint8Array<ArrayBuffer>; html: string; text: string } | null {
  if (raw === null || typeof raw !== 'object') return null
  const o = raw as Record<string, unknown>
  if (typeof o.rtf !== 'string' || o.rtf.length === 0) return null
  let rtf: Uint8Array<ArrayBuffer>
  try {
    rtf = base64ToBytes(o.rtf) as Uint8Array<ArrayBuffer>
  } catch {
    return null
  }
  const html = typeof o.html === 'string' ? o.html : ''
  const text = typeof o.text === 'string' ? o.text : ''
  if (rtf.length === 0 || rtf.length + html.length + text.length > CLIPBOARD_NATIVE_MAX_BYTES) {
    return null
  }
  return { rtf, html, text }
}

/** v2.2 — build the wire frames for one browser → agent NATIVE
 *  transfer: `clipboard:native-begin` header, ≤16 KiB binary frames
 *  (rtf ++ html UTF-8 ++ text UTF-8), `clipboard:native-end` trailer.
 *  Null when the combined payload exceeds the cap. Exported for
 *  tests. */
export function buildClipboardNativeFrames(
  rtf: Uint8Array<ArrayBuffer>,
  html: string,
  text: string,
): { id: string; begin: string; frames: Uint8Array<ArrayBuffer>[]; end: string } | null {
  const enc = new TextEncoder()
  const htmlBytes = enc.encode(html)
  const textBytes = enc.encode(text)
  const total = rtf.length + htmlBytes.length + textBytes.length
  if (rtf.length === 0 || total > CLIPBOARD_NATIVE_MAX_BYTES) return null
  const combined = new Uint8Array(total)
  combined.set(rtf, 0)
  combined.set(htmlBytes, rtf.length)
  combined.set(textBytes, rtf.length + htmlBytes.length)
  const id =
    'cb-native-' +
    Date.now().toString(36) +
    '-' +
    Math.random().toString(36).slice(2, 10)
  const frames: Uint8Array<ArrayBuffer>[] = []
  for (let off = 0; off < combined.length; off += CLIPBOARD_IMG_FRAME_BYTES) {
    frames.push(combined.subarray(off, Math.min(off + CLIPBOARD_IMG_FRAME_BYTES, combined.length)))
  }
  return {
    id,
    begin: JSON.stringify({
      t: 'clipboard:native-begin',
      id,
      rtf_bytes: rtf.length,
      html_bytes: htmlBytes.length,
      text_bytes: textBytes.length,
    }),
    frames,
    end: JSON.stringify({ t: 'clipboard:native-end', id }),
  }
}

/** Clipboard auto-sync opt-out. Default ON — only an explicit '0'
 *  disables (the feature is the whole point of clipboard v2; users
 *  who want the old button-driven flow flip the Settings toggle). */
const CLIPBOARD_AUTO_SYNC_STORAGE_KEY = 'meshharbor-rc-clipboard-auto'

function readStoredClipboardAutoSync(): boolean {
  try {
    return globalThis.localStorage?.getItem(CLIPBOARD_AUTO_SYNC_STORAGE_KEY) !== '0'
  } catch {
    return true
  }
}

function persistClipboardAutoSync(on: boolean) {
  try {
    globalThis.localStorage?.setItem(CLIPBOARD_AUTO_SYNC_STORAGE_KEY, on ? '1' : '0')
  } catch {
    /* best-effort */
  }
}

/** Chrome 148+ regressed `RTCRtpScriptTransform`: the transform attaches,
 *  `configure()` reports success, but encoded frames are never delivered
 *  to the transformer's readable AND the default `<video>` path stays
 *  starved too (Chrome holds frames on neither pipe). Field repro on
 *  Chrome 148 (Chromium 148): worker's 3 s watchdog fires + auto-fallback
 *  to `<video>` doesn't render either, viewer stays blank 1-2 min.
 *
 *  We pre-empt the broken activation: when this returns `true`,
 *  `installWebCodecsTransform()` returns false immediately and the
 *  default `<video>` element renders normally.
 *
 *  Exported for tests. Tracked upstream — once a Chromium fix lands
 *  and ships, bump the upper bound or remove the gate entirely. */
export function isChromeWithBrokenScriptTransform(): boolean {
  const nav = globalThis.navigator as
    | (Navigator & { userAgentData?: { brands?: { brand: string; version: string }[] } })
    | undefined
  if (!nav) return false
  const brands = nav.userAgentData?.brands
  if (brands && brands.length) {
    for (const b of brands) {
      if (b.brand === 'Chromium' || b.brand === 'Google Chrome') {
        const v = parseInt(b.version, 10)
        if (Number.isFinite(v) && v >= 148) return true
      }
    }
    return false
  }
  const ua = nav.userAgent ?? ''
  const m = /Chrome\/(\d+)/.exec(ua)
  if (m) {
    const v = parseInt(m[1], 10)
    if (Number.isFinite(v) && v >= 148) return true
  }
  return false
}

/** Wire-format constants for the `video-bytes` DataChannel. The label
 *  must match the agent's `on_data_channel` arm at peer.rs:494. The
 *  channel is reliable + ordered because (a) SCTP is doing the
 *  reassembly anyway and (b) dropping a P-frame would force the
 *  worker to wait for the next IDR — far worse than a few ms of
 *  retransmit latency. */
export const VP9_444_DC_LABEL = 'video-bytes'

/**
 * FR-17 stage B — how the `video-bytes` channel is opened.
 *
 * Historically `{ ordered: true }`, justified as "SCTP is doing the
 * reassembly anyway, and dropping a P-frame is far worse than a few ms
 * of retransmit latency". True on a LAN; falsified on a 90-210 ms relay,
 * where one lost chunk head-of-line-blocks everything behind it and the
 * backlog has no bound — measured `send_wait_max` 10,263 ms on an agent
 * whose encoder was idle at 8-12 ms/frame.
 *
 * `maxRetransmits: 0` rather than a bounded retransmit is deliberate and
 * is coupled to the RECEIVER. Stage A's assembler treats a chunk-index
 * jump as an unrecoverable gap: it drops the frame and asks for an IDR.
 * That is exactly right when a lost chunk never arrives, and WRONG the
 * moment retransmits are allowed — a chunk that arrives one RTT late
 * would be discarded as a gap, converting a recoverable frame into a
 * lost one plus a keyframe request. Testing 1-2 retransmits (stage C)
 * therefore requires a reorder buffer in the worker first; it is not a
 * number that can be turned up on its own.
 *
 * ⚠️ Unordered is only legal WITH framing. An unframed stream is a bare
 * byte sequence whose reassembly depends entirely on arrival order, so
 * delivering it out of order does not degrade the picture — it produces
 * garbage the decoder reports as corruption. This function is the single
 * place that pairing is enforced, so the two can never be set
 * independently by a caller who has not thought about it.
 */
export function videoDcOptions(
  chunkFraming: boolean,
  unordered: boolean,
): RTCDataChannelInit {
  if (!chunkFraming || !unordered) return { ordered: true }
  return { ordered: false, maxRetransmits: 0 }
}

/** Field opt-in for stage B, mirroring `storedDecodePref`'s A/B knob.
 *  Default OFF: this changes the delivery guarantee of the video path,
 *  and the FR's own acceptance bar is a measured relay-pair improvement,
 *  not a plausible argument. Pure + exported for tests. */
export function storedUnorderedVideo(): boolean {
  try {
    return globalThis.localStorage?.getItem('meshharbor-rc-unordered-video') === '1'
  } catch {
    /* privacy mode - default off */
    return false
  }
}

/** FR-131 P2 (upstream FR-135 R1) — the per-browser kill switch for recovering
 *  a decode error in place. `localStorage.setItem('meshharbor-rc-decode-recover',
 *  '0')`, then reconnect: a decoder that fails after its first frame stops the
 *  path again, and the media watchdog re-creates the session about 10 s later
 *  (the old path). Anything else, or no value, leaves recovery on, and so does
 *  storage that cannot be read. Read once per connect, like every
 *  `meshharbor-rc-*` knob. Pure + exported for tests. */
export const DECODE_RECOVER_STORAGE_KEY = 'meshharbor-rc-decode-recover'

export function storedDecodeRecover(): boolean {
  try {
    const raw = globalThis.localStorage?.getItem(DECODE_RECOVER_STORAGE_KEY)
    return (raw ?? '').trim() !== '0'
  } catch {
    return true
  }
}

/** Short codec name to pass into `new RTCRtpScriptTransform(worker,
 *  { codec })`. Reads the first negotiated codec off
 *  `RTCRtpReceiver.getParameters().codecs` and maps it back to our
 *  protocol's short name. Defaults to 'h264' when nothing has
 *  negotiated yet or the mime type is unrecognised. Exported for tests. */
export function shortCodecFromReceiver(
  receiver: Pick<RTCRtpReceiver, 'getParameters'> | null | undefined,
): RcPreferredCodec {
  if (!receiver) return 'h264'
  let mime = ''
  try {
    const params = receiver.getParameters()
    const codecs = (params as { codecs?: Array<{ mimeType?: string }> }).codecs
    if (codecs && codecs.length > 0 && codecs[0]?.mimeType) {
      mime = codecs[0].mimeType.toLowerCase()
    }
  } catch {
    return 'h264'
  }
  if (mime.includes('h265') || mime.includes('hevc')) return 'h265'
  if (mime.includes('av1')) return 'av1'
  if (mime.includes('vp9')) return 'vp9'
  if (mime.includes('vp8')) return 'vp8'
  return 'h264'
}

/** Inspect the negotiated codec by reading the remote SDP answer.
 *  More reliable than `RTCRtpReceiver.getParameters()` at
 *  `pc.ontrack` time — Chrome populates that lazily and it's often
 *  empty on first read, which silently defaulted us to H.264 even
 *  when HEVC was negotiated. The SDP, in contrast, is fully settled
 *  by the time ontrack fires (it fires as a consequence of SRD).
 *
 *  Parses the first video m-line's first payload type, then finds
 *  the matching a=rtpmap entry. Returns `null` when nothing could
 *  be parsed — the caller falls back to the receiver-based detector.
 *  Exported for tests so the parse rule is locked. */
export function codecFromSdp(sdp: string | null | undefined): RcPreferredCodec | null {
  if (!sdp) return null
  const lines = sdp.split(/\r?\n/)
  let videoPt: string | null = null
  for (const line of lines) {
    if (line.startsWith('m=video')) {
      // m=video <port> <proto> <pt1> <pt2> ...
      const parts = line.split(' ')
      videoPt = parts[3] ?? null
      break
    }
  }
  if (!videoPt) return null
  const rtpmapPrefix = `a=rtpmap:${videoPt} `
  for (const line of lines) {
    if (!line.startsWith(rtpmapPrefix)) continue
    // a=rtpmap:<pt> <codec>/<rate>[/<params>]
    const rest = line.slice(rtpmapPrefix.length).trim()
    const codec = (rest.split('/')[0] ?? '').toLowerCase()
    switch (codec) {
      case 'h264':
        return 'h264'
      case 'h265':
      case 'hevc':
        return 'h265'
      case 'av1':
      case 'av1x':
        return 'av1'
      case 'vp9':
        return 'vp9'
      case 'vp8':
        return 'vp8'
      default:
        return null
    }
  }
  return null
}

/** Given the full set of browser-supported codecs and an optional
 *  override, return the list the agent should see in `browser_caps`.
 *  When `preferred` is set, only that codec (plus H.264 as a safety
 *  fallback if the browser has it) is forwarded — so the agent's
 *  `pick_best_codec` can only land on the preferred one, or fall back
 *  to H.264 if the agent itself lacks support. Exported for tests. */
export function filterCapsByPreference(
  caps: string[],
  preferred: RcPreferredCodec | null,
): string[] {
  if (preferred == null) return caps
  const out = caps.filter((c) => c === preferred)
  // Always keep H.264 as a parachute — if the user forces AV1 but the
  // agent on this host can't encode AV1, we want a working session
  // rather than a failed one.
  if (preferred !== 'h264' && caps.includes('h264')) {
    out.push('h264')
  }
  return out
}

/**
 * rc.19: optional argument carrying the current agent's reactive
 * record so the composable can read `capabilities.files` (file-DC
 * v3 cap list including `"resume"`) without a separate Pinia
 * dependency. `RemoteControl.vue` passes its `agent: Ref<Agent>`;
 * tests + older callers can omit it and `supportsResume` falls
 * back to false (legacy rc.18 fail-fast upload semantics).
 */
export function useRemoteControl(
  agent?: Ref<(Pick<Agent, 'id' | 'os' | 'capabilities' | 'peer_auth_key'> & Partial<Pick<Agent, 'is_online'>>) | null>,
  opts?: {
    external?: boolean
    shareGrantId?: () => string | null
    /**
     * FR-100 P2a — the signed-in user's id, which the device's signature over
     * its answer names. Without it this page never asks for one.
     */
    userId?: () => string | null
    /**
     * X14 — opt-in initial child download connection count (0..4, default 0 = OFF).
     * When >= 1 on an ordinary in-org session, `connect()` advertises
     * `'file-child-download'` in `browser_caps`.
     */
    childDownloadConnections?: number
    /**
     * X14 — opt-in initial child upload connection count (0..8, default 0 = OFF).
     * When >= 1 on an ordinary in-org session, `connect()` advertises
     * `'file-child-upload'` in `browser_caps`. Independent from download.
     */
    childUploadConnections?: number
    /**
     * 0.5.0 — Admin silent monitoring mode (watch + optional takeover of an
     * active RC session). Suppresses host-mutating resolution/display-match
     * requests and keeps input disabled until the server authorizes takeover
     * and the agent confirms ownership in `rc:control.state`.
     */
    silentMonitor?: boolean
    /**
     * 0.5.0 — Optional specific active regular RC session ID to bind a silent
     * monitor to (forwarded as `monitor_target_session_id` on `rc:session.request`).
     */
    monitorTargetSessionId?: () => string | null
    /**
     * Display Match intent getter from the viewer (true when Display Match is
     * enabled and supported for this target). Suppresses competing Fit
     * resolution sends during connect, control-DC open, and standby promotion
     * unless the host refuses Display Match.
     */
    displayMatchEnabled?: () => boolean
  },
) {
  const ws = useWsStore()
  const silentMonitor = opts?.silentMonitor === true
  const phase = ref<RcPhase>('idle')

  // X14 — concurrent download child connections (0..4, default 0 = OFF) and
  // upload child connections (0..8, default 0 = OFF).
  const clampDownloadChildConnections = (n: number): number =>
    Number.isFinite(n) ? Math.max(0, Math.min(4, Math.floor(n))) : 0
  const clampUploadChildConnections = (n: number): number =>
    Number.isFinite(n) ? Math.max(0, Math.min(8, Math.floor(n))) : 0
  const readStoredChildConnections = (): number => {
    try {
      const raw = globalThis.localStorage?.getItem('meshharbor-rc-download-children')
      if (raw === null || raw === undefined || raw === '') return 0
      return clampDownloadChildConnections(Number(raw))
    } catch {
      return 0
    }
  }
  const readStoredUploadChildConnections = (): number => {
    try {
      const raw = globalThis.localStorage?.getItem('meshharbor-rc-upload-children')
      if (raw === null || raw === undefined || raw === '') return 0
      return clampUploadChildConnections(Number(raw))
    } catch {
      return 0
    }
  }
  const concurrentDownloadChildren = ref<number>(
    clampDownloadChildConnections(opts?.childDownloadConnections ?? readStoredChildConnections()),
  )
  function setConcurrentDownloadChildren(n: number) {
    const clamped = clampDownloadChildConnections(n)
    concurrentDownloadChildren.value = clamped
    try {
      globalThis.localStorage?.setItem('meshharbor-rc-download-children', String(clamped))
    } catch {
      /* ignore storage errors */
    }
  }
  const concurrentUploadChildren = ref<number>(
    clampUploadChildConnections(opts?.childUploadConnections ?? readStoredUploadChildConnections()),
  )
  function setConcurrentUploadChildren(n: number) {
    const clamped = clampUploadChildConnections(n)
    concurrentUploadChildren.value = clamped
    try {
      globalThis.localStorage?.setItem('meshharbor-rc-upload-children', String(clamped))
    } catch {
      /* ignore storage errors */
    }
  }
  const fileChildRevoked = ref(false)
  let lastIceServers: IceServer[] = []
  /** FR-121 — the local agent's descriptor this session's request carried,
   *  for `rc:ready`'s zone route. */
  let sessionLocalRelay: LocalRelayDescriptor | null = null
  let sessionLocalRelayProbe: Promise<LocalRelayDescriptor | null> | null = null
  let requestCarriedLocalRelay = false
  /** FR-121 — the zone route the last `rc:ready` named, for the failure hint. */
  let sessionZoneRoute: string | null = null
  let fileChildKeyPair: { pair: CryptoKeyPair; publicKeyB64: string } | null = null
  let fileChildRegistered = false
  let fileChildRegistrationPromise: Promise<{ pair: CryptoKeyPair; publicKeyB64: string }> | null =
    null
  type ActiveChildPeer = {
    transferId: string
    pc: RTCPeerConnection
    dc: RTCDataChannel | null
    remoteDescriptionSet: boolean
    pendingIce: RTCIceCandidateInit[]
    reject: (err: Error) => void
  }
  const activeChildPeers = new Map<string, ActiveChildPeer>()
  let pendingChildRegister: {
    resolve: () => void
    reject: (err: Error) => void
    timer: ReturnType<typeof setTimeout>
  } | null = null
  const pendingChildPrepare = new Map<
    string,
    {
      transferId: string
      resolve: () => void
      reject: (err: Error) => void
      timer: ReturnType<typeof setTimeout>
    }
  >()
  const pendingChildReserve = new Map<
    string,
    Array<{
      resolve: (childId: string) => void
      reject: (err: Error) => void
      timer: ReturnType<typeof setTimeout>
    }>
  >()
  type ProbeWaiter = {
    name?: string
    size?: number | null
    mime?: string
    etag?: string
    channel?: RTCDataChannel
    resolve: (meta: { name: string; size: number | null; mime?: string; etag?: string }) => void
    reject: (err: Error) => void
    timer: ReturnType<typeof setTimeout>
  }
  const pendingProbePromises = new Map<string, ProbeWaiter>()

  function closeTransferFileChildren(transferId: string, reason: string) {
    for (const [k, w] of Array.from(pendingChildPrepare.entries())) {
      if (w.transferId === transferId) {
        clearTimeout(w.timer)
        pendingChildPrepare.delete(k)
        w.reject(new Error(reason))
      }
    }
    const reserveList = pendingChildReserve.get(transferId)
    if (reserveList) {
      pendingChildReserve.delete(transferId)
      for (const w of reserveList) {
        clearTimeout(w.timer)
        w.reject(new Error(reason))
      }
    }
    const probeWaiter = pendingProbePromises.get(`${transferId}-probe`)
    if (probeWaiter) {
      clearTimeout(probeWaiter.timer)
      pendingProbePromises.delete(`${transferId}-probe`)
      probeWaiter.reject(new Error(reason))
    }
    for (const [childId, child] of Array.from(activeChildPeers.entries())) {
      if (child.transferId === transferId) {
        activeChildPeers.delete(childId)
        try {
          child.dc?.close()
        } catch {
          /* ignore */
        }
        try {
          child.pc.close()
        } catch {
          /* ignore */
        }
        child.reject(new Error(reason))
      }
    }
  }

  function closeAllFileChildren(reason: string, resetKey = false) {
    if (pendingChildRegister) {
      clearTimeout(pendingChildRegister.timer)
      const r = pendingChildRegister
      pendingChildRegister = null
      r.reject(new Error(reason))
    }
    fileChildRegistrationPromise = null
    for (const [k, w] of Array.from(pendingChildPrepare.entries())) {
      clearTimeout(w.timer)
      pendingChildPrepare.delete(k)
      w.reject(new Error(reason))
    }
    for (const [k, list] of Array.from(pendingChildReserve.entries())) {
      pendingChildReserve.delete(k)
      for (const w of list) {
        clearTimeout(w.timer)
        w.reject(new Error(reason))
      }
    }
    for (const [k, w] of Array.from(pendingProbePromises.entries())) {
      clearTimeout(w.timer)
      pendingProbePromises.delete(k)
      w.reject(new Error(reason))
    }
    for (const [childId, child] of Array.from(activeChildPeers.entries())) {
      activeChildPeers.delete(childId)
      try {
        child.dc?.close()
      } catch {
        /* ignore */
      }
      try {
        child.pc.close()
      } catch {
        /* ignore */
      }
      child.reject(new Error(reason))
    }
    if (resetKey) {
      fileChildKeyPair = null
      fileChildRegistered = false
    }
  }

  // FR-52 P4e — this instance drives an EXTERNAL session (the /connect page).
  // FIXED for the instance's life, and deliberately separate from the login
  // it holds: with no login in hand an external viewer refuses to offer or to
  // accept an answer — it never falls back to an unsealed, ordinary session.
  // The browser-side twin of the device remembering an ended external session.
  const externalMode = opts?.external === true
  const sharedMode = !!opts?.shareGrantId
  let externalAuth: ExternalSessionAuth | null = null
  function forgetExternalAuth() {
    externalAuth?.appKey.fill(0)
    externalAuth = null
  }

  // FR-100 P2a — the device's signature over its answer. `peerAuthPlan` is
  // decided when the request goes out, for the agent THAT request names (a
  // device switch can race it); `peerAuthAsked` is what the offer then asked,
  // so the answer is judged against exactly that. Both live for one attempt.
  let peerAuthPlan: { agentId: string; userId: string } | null = null
  let peerAuthAsked: {
    agentId: string
    userId: string
    sessionId: string
    nonce: string
    offerFingerprint: string
  } | null = null
  /**
   * What this page concluded about the last answer it asked a device to sign:
   * the verdict, whose (user, device) pin it concerns, and both keys'
   * fingerprints. Kept across a failed attempt on purpose (the error view
   * offers "trust the new key" from it); cleared when the next offer goes out.
   */
  const peerAuth = ref<PeerAuthJudgement | null>(null)
  let peerAuthPinStore: PeerAuthPins | null = null
  const peerAuthPins = (): PeerAuthPins => (peerAuthPinStore ??= storagePins(browserStorage()))
  // FR-100 P2b — this browser's own key for the attempt's user, loading from
  // the moment the request goes out so the offer never waits on it. `null`
  // when this browser cannot keep one: the offer then asks without signing.
  let peerAuthKey: Promise<CryptoKeyPair | null> | null = null

  /**
   * FR-100 P2a — ask the device this request names to sign its answer? Only
   * when the page's agent IS that device (its row carries what it signs
   * with), the user is known (the signature names them), this page can verify
   * at all, and the shared rules hold (`shouldAskPeerAuth`).
   */
  function planPeerAuth(agentId: string): { agentId: string; userId: string } | null {
    const row = agent?.value?.id === agentId ? agent.value : null
    const userId = opts?.userId?.() ?? null
    if (!row || !userId || !peerAuthCanVerify()) return null
    const ask = shouldAskPeerAuth({
      external: externalMode,
      rpc: row.capabilities?.rpc,
      peerAuthKey: row.peer_auth_key,
      disabled: peerAuthAskDisabled(browserStorage()),
    })
    return ask ? { agentId, userId } : null
  }

  /**
   * FR-100 P2a — the person chose to trust the device's NEW key after a
   * `key-changed` refusal: pin it, so the next attempt proceeds. It trusts
   * that key and nothing else: the next answer must still carry a signature
   * that verifies under it, over its own session.
   */
  function trustPeerAuthKey(): boolean {
    if (!trustChangedKey(peerAuth.value, peerAuthPins())) return false
    peerAuth.value = null
    return true
  }

  /**
   * rc.19: resume opt-in gate. True only when the agent has
   * advertised `"resume"` in `capabilities.files`. Browsers that
   * see no resume cap (rc.18 agents, or rc.19 agents with browse
   * disabled) keep the legacy direct-pump-with-fail-fast path.
   */
  const supportsResume: ComputedRef<boolean> = computed(() => {
    const files = agent?.value?.capabilities?.files
    return Array.isArray(files) && files.includes('resume')
  })
  /** Clipboard protocol-v2 capability gates (see AgentCaps.clipboard).
   *  Empty on old agents → v1 button-driven text-only flow. */
  const clipboardCaps: ComputedRef<string[]> = computed(() => {
    const c = agent?.value?.capabilities?.clipboard
    return Array.isArray(c) ? c : []
  })

  /** FR-13 (#789): the host is a Mac — its primary modifier is Cmd. */
  const hostIsMac: ComputedRef<boolean> = computed(() => agent?.value?.os === 'macos')
  /** FR-13: translate the viewer's Ctrl to the mac host's Cmd (default ON
   *  for mac hosts; the toolbar toggle restores literal Ctrl for terminal
   *  work — SIGINT et al). No effect on non-mac hosts. */
  const ctrlAsCmd = ref(true)
  // Release-consistency state for translateModifierForHost — per-HID map keyed
  // on what was actually sent so overlapping Left+Right Ctrl or a mid-hold
  // toggle flip can never strand a held Cmd or Ctrl.
  const ctrlSubState: CtrlSubState = { ctrlHeldAsCmd: false, held: new Map() }
  /** Incremented whenever `releaseHeldInputs()` runs so `TouchControls`
   *  synchronizes its driver/UI state with host key/button releases. */
  const inputReleaseEpoch = ref(0)
  let inputSeq = 0
  let inputHeartbeatSeq = 0
  let activeReleaseHeldInputs: (() => void) | null = null
  let stopHeldKeyHeartbeat: (() => void) | null = null
  // Bounded FIFO for stateful input edges produced while the negotiated
  // `input-reliable` DC is still `'connecting'`, preventing press/release
  // reordering across unordered `input` vs ordered `input-reliable`.
  const PENDING_RELIABLE_INPUT_MAX = 64
  const pendingReliableInput: Record<string, unknown>[] = []
  // Shared HID key ownership across physical keyboard (`phys:<code>`),
  // TouchControls (`ctrl:<usage>`), and MobileKeyboard/toolbar (`virtual`).
  // Suppresses premature OS KeyUp while another source still holds the HID
  // and avoids redundant modifier KeyDowns across overlapping sources.
  const hidOwners = new Map<number, Set<string>>()
  const supportsClipboardAck = computed(() => clipboardCaps.value.includes('ack'))
  const supportsClipboardEvents = computed(() => clipboardCaps.value.includes('events'))
  const supportsClipboardImages = computed(() => clipboardCaps.value.includes('images'))
  const supportsClipboardHtml = computed(() => clipboardCaps.value.includes('html'))
  /** v2.2 — the REMOTE agent can read/write RTF (embedded images).
   *  Needed for the full-fidelity path, but only usable when the
   *  VIEWER also has a local bridge (see `localClipboardBridge`). */
  const supportsClipboardNative = computed(() => clipboardCaps.value.includes('native'))
  /** v2.2 — whether THIS machine's local agent exposes the loopback
   *  clipboard bridge. Probed once per connect (loopback is never
   *  firewalled); null until probed, then true/false. When true, the
   *  viewer reads native RTF locally and ships it, and writes remote
   *  RTF back to the local clipboard — the Word↔Word fidelity path. */
  const localClipboardBridge = ref<boolean | null>(null)
  /** The discovery port the local Windows-native bridge answered on
   *  (a host with several agents binds distinct ports from the
   *  candidate range). Null until the probe finds one. */
  const localClipboardBridgePort = ref<number | null>(null)
  const error = ref<string | null>(null)
  const errorCode = ref<string | null>(null)
  const sessionId = ref<string | null>(null)
  /**
   * Auto-reconnect state. `lastConnectArgs` remembers the user's
   * original `connect(agentId, permissions)` call so a reconnect can
   * re-establish the same session against the same agent without
   * the operator hitting Connect again. `reconnectAttempt` is exposed
   * so the viewer can render "Reconnecting (3/6)..." in the toolbar
   * — silent retries are confusing when an operator is watching the
   * stream go dark. `reconnectTimer` is private; managed by
   * scheduleReconnect / cancelReconnect.
   */
  let lastConnectArgs: { agentId: string; permissions: string; orgId?: string } | null = null
  /** #1631 - the late-create terminator over the module-level entries, bound
   *  to this store's socket (see `createAbandonedRequestRegistry`). */
  const abandonedRequests = createAbandonedRequestRegistry(
    ws,
    RC_LATE_CREATE_WINDOW_MS,
    ABANDONED_REQUESTS,
  )
  /** #1631 - the generation of the `connect()` in flight. Every teardown
   *  bumps it, so a pre-flight that resumes after its composable was torn
   *  down (disconnect(), failWith(), a scoped rc:terminate, the ladder)
   *  finds `gen !== connectGen` and stops before it creates a peer or sends
   *  a request on behalf of a state that no longer exists. */
  let connectGen = 0
  /** #1631 - an `rc:session.request` went out and nothing has answered it
   *  yet: neither a create (adopted -> false) nor a failing rc:error
   *  (failWith -> false). Deliberately NOT cleared by teardown(): the
   *  ladder's teardown after a request timeout does not answer the request,
   *  and its late create is exactly what `abandonedRequests` exists to
   *  release. Consumed by disconnect(). */
  let requestSent = false
  const reconnectAttempt = ref(0)
  /** FR-141 — non-null while recovering from a graceful device restart/update
   *  (`rc:ended { limit: "restart" }`), keeping the last painted frame visible
   *  under a soft banner while reconnecting with `continues_from`. */
  const restartingDevice = ref<RcRestartRecovery | null>(null)
  let continuesFromId: string | null = null
  let continuesUntilMs = 0

  function noteRestartContinuity(
    prevSid: string | null,
    restartBanner?: { etaMs: number; toVersion: string | null },
  ) {
    if (!externalMode && !sharedMode && prevSid && /^[0-9a-f]{24}$/.test(prevSid)) {
      continuesFromId = prevSid
      continuesUntilMs = Date.now() + RC_CONTINUE_WINDOW_MS
    }
    if (restartBanner && !externalMode && !sharedMode) {
      restartingDevice.value = {
        etaMs: restartBanner.etaMs,
        toVersion: restartBanner.toVersion,
        startedAt: Date.now(),
      }
    }
  }

  function clearRestartContinuity() {
    continuesFromId = null
    continuesUntilMs = 0
    restartingDevice.value = null
  }
  /**
   * FR-27 P10 - who ended the last session when it was not this viewer:
   * `'host'` after a `host_disconnect` (the person at the device clicked
   * Disconnect on their screen). The view renders it as a notice with an
   * explicit Reconnect; cleared by the next user-initiated connect().
   */
  const endedBy = ref<'host' | null>(null)
  /** FR-22 - ms from `rc:session.request` to the first painted frame on
   *  the attempt that succeeded. Null until one does. Exposed so the
   *  viewer HUD and the field can read a NUMBER instead of an anecdote:
   *  "sometimes 10-15 s" is not something a fix can be measured against. */
  const lastTtffMs = ref<number | null>(null)
  // FR-22 - the operator-facing half of the connect timing. The snackbar
  // store is a module singleton, so this is the same surface every other
  // part of the app already writes to.
  const { showSnackbar } = useSnackbar()
  /** Last time a STALL snackbar was shown, so a flapping path cannot
   *  bury its own message under repeats. */
  let lastStallSnackAtMs = -Infinity
  /** FR-22 - has ANY attempt in this connect cycle already painted a
   *  frame? Distinguishes "the session dropped and came back" from "the
   *  request was never answered", which the attempt counter alone cannot.
   *  Cleared by a fresh user-initiated connect, not by a retry. */
  let sessionEverPainted = false

  /** FR-22 - per-attempt connect timing. Null outside an attempt; a
   *  retry replaces it wholesale so the ladder's second attempt cannot
   *  overwrite the first one's marks and make a two-attempt connect read
   *  as one fast one. */
  let connectTiming: RcConnectRecorder | null = null
  /** FR-22 part 4 - the console line, persisted. One POST per finished
   *  attempt into `agent_logs` (source `browser`, target `rc.connect`) so
   *  a stall's phase outlives the tab. Best effort: it can never throw,
   *  retry, or surface anything to the operator. */
  const connectTimingUploader = createConnectTimingUploader()
  /** FR-22 part 4 - the `rc:error` code that ended the live attempt, if
   *  one did. In the marks a refusal and a silence stop at the same missing
   *  step; this is what tells them apart in the record. Cleared per attempt. */
  let attemptErrorCode: string | null = null

  /** Emit the current attempt's timing once, then release it. `reason`
   *  distinguishes the success line from the abandonment line, because
   *  an INCOMPLETE record is the diagnostically valuable one - the
   *  missing mark names the step that never completed.
   *
   *  `retried` (FR-22 part 4): the ladder advanced past a live attempt for
   *  a reason other than a phase bound - a transient `rc:error` it rides,
   *  an ICE failure, dead air before the first frame. Such an attempt used
   *  to be replaced by the next `beginAttempt()` with no line and no
   *  record; it is persisted like the others but, like `closed`, never
   *  reaches the snackbar, whose verdict vocabulary is about stalls. */
  function logConnectTiming(reason: 'first-frame' | 'abandoned' | 'closed' | 'retried') {
    const t = connectTiming
    if (!t) return
    // A successful attempt reports exactly once, at first paint. Later
    // teardown must not re-log it as if it were a second connect.
    if (reason !== 'first-frame' && t.done()) {
      connectTiming = null
      disarmVisibilityTiming()
      return
    }
    connectTiming = null
    disarmVisibilityTiming()
    const snap = t.snapshot()
    const line = formatConnectTiming(snap)
    if (reason === 'first-frame') {
      lastTtffMs.value = snap.marks.first_frame ?? null
      sessionEverPainted = true
      console.info('[rc] connect', line)
    } else {
      console.warn('[rc] connect', reason, line)
    }
    // FR-22 part 4 - persist what was just printed. Filed under the PAGE's
    // org (membership is what let the operator open this page; the route
    // refuses any other), with the device's org alongside when it differs
    // (FR-52 cross-org). `sessionId` is still set here on every path that
    // reaches this line - `scheduleReconnect` reports before it clears it,
    // and `disconnect`/`failWith` clear `lastConnectArgs` only afterwards -
    // and its ABSENCE is the record of a stall in `requesting`.
    const outcome: RcConnectOutcome = reason === 'first-frame' ? 'first_frame' : reason
    connectTimingUploader.send(snap, {
      tenantId: expectedOrgTid(null, location.pathname) ?? lastConnectArgs?.orgId ?? null,
      agentOrgId: lastConnectArgs?.orgId ?? null,
      agentId: lastConnectArgs?.agentId ?? null,
      sessionId: sessionId.value,
      outcome,
      errorCode: attemptErrorCode,
    })
    // FR-22 - tell the OPERATOR, not just the console. A devtools line
    // is invisible during exactly the sessions this exists to explain,
    // and "it was slow again" is not a report anyone can act on. The
    // verdict names which wait dominated in plain words, so a slow
    // connect becomes a fact someone can pass on without opening
    // devtools - which is what turns this from telemetry into the route
    // to the root cause.
    //
    // Cancellation is excluded on purpose: the operator pressed the
    // button, so telling them their own action interrupted a connect is
    // noise, not information. So is a ladder advance the operator was
    // already told about by the error path that caused it.
    if (reason === 'closed' || reason === 'retried') return
    const verdict = describeConnectTiming(snap)
    if (!verdict.notable) return
    // Throttle the STALL warnings only. A flapping path abandons an
    // attempt every few seconds, and one snackbar per abandonment is
    // spam that buries the message it is trying to deliver. The
    // resolution ("connected after N failed attempts") is never
    // throttled: suppressing the line that says it finally worked, while
    // having shown the one that said it was failing, would leave the
    // operator with a warning and no ending.
    const nowMs = typeof performance !== 'undefined' ? performance.now() : Date.now()
    if (reason === 'abandoned') {
      if (nowMs - lastStallSnackAtMs < STALL_SNACK_MIN_GAP_MS) return
      lastStallSnackAtMs = nowMs
    }
    showSnackbar(verdict.text, verdict.color, 8000)
  }

  /** Mark a connect milestone on the live attempt, if any. A no-op
   *  outside an attempt, so callers never have to guard. */
  function markConnect(name: RcConnectMark) {
    connectTiming?.mark(name)
  }
  /** FR-22 part 4 - a tab that goes hidden mid-attempt taints that
   *  attempt's paint timing (standing rule: no rAF, no valid `first_frame`).
   *  The recorder starts from the visibility at `beginAttempt` and this
   *  listener catches a change during the attempt. Armed with the recorder,
   *  released with it, and on unmount. */
  function onVisibilityTiming() {
    if (globalThis.document.visibilityState === 'hidden') connectTiming?.noteHidden()
  }
  let visibilityTimingArmed = false
  function armVisibilityTiming() {
    if (visibilityTimingArmed || typeof document === 'undefined') return
    visibilityTimingArmed = true
    document.addEventListener('visibilitychange', onVisibilityTiming)
  }
  function disarmVisibilityTiming() {
    if (!visibilityTimingArmed) return
    visibilityTimingArmed = false
    document.removeEventListener('visibilitychange', onVisibilityTiming)
  }
  /** Consecutive sessions that connected but never delivered a frame —
   *  drives `deadAirDelayMs`. Cleared the moment media actually moves. */
  const deadAirStreak = ref(0)
  /** Has media EVER advanced on the current session? The media watchdog
   *  owns this; it is what "the connection is genuinely working" means,
   *  as opposed to merely having reached `connected`. */
  let mediaEverFlowed = false
  // PR-1 rehome: consecutive `agent_on_other_pod` streak. Each one
  // re-keys + redials the WS (bounded by RC_REHOME_MAX_REDIALS, then
  // the infinite ladder carries on without socket cycling). Reset by
  // cancelReconnect (user action / successful connect).
  let rehomeStreak = 0
  // Non-terminal, user-facing progress notice (e.g. "rerouting...").
  // Shown by the view alongside the spinner; never blocks retries.
  const notice = ref<string | null>(null)
  let reconnectTimer: ReturnType<typeof setTimeout> | null = null

  // ── S3 viewer resilience state ──────────────────────────────────
  /** Sub-connected health; null = fully healthy (or not connected). */
  const degraded = ref<RcDegradedReason | null>(null)
  /** Armed when pc hits 'disconnected'; fires scheduleReconnect if it
   *  hasn't recovered within RC_PC_DISCONNECTED_GRACE_MS. */
  let pcDisconnectedTimer: ReturnType<typeof setTimeout> | null = null
  /** Abandons a 'requesting'/'negotiating' attempt that hangs. */
  let signalingTimer: ReturnType<typeof setTimeout> | null = null
  /** 1 Hz media-progress watchdog (runs only while connected). */
  let watchdogTimer: ReturnType<typeof setInterval> | null = null
  let stallTicks = 0
  /** rcfix 2026-11-04 — ticks with no inbound progress of any kind. */
  let deadTicks = 0
  let lastMediaProgress: MediaProgress = { rtpBytes: 0, vp9Frames: 0, hevcFrames: 0 }
  let lastTransportBytes = 0
  // Wave 2 — tiered recovery ladder, stationary-desktop suppression & make-before-break standby peer
  const recoveryLadder = createRecoveryLadder()
  const recoveryTier = ref(0)
  const peerGuard = createStandbyHandoverState()
  const activePeerGen = ref(0)
  const standbyHandoverActive = ref(false)
  let workerDecodeStalled = false
  let lastUserInputSentAtMs = 0
  let lastControlOrCursorInboundMs = 0

  function clearPcDisconnectedTimer() {
    if (pcDisconnectedTimer !== null) {
      clearTimeout(pcDisconnectedTimer)
      pcDisconnectedTimer = null
    }
  }

  function clearSignalingTimeout() {
    if (signalingTimer !== null) {
      clearTimeout(signalingTimer)
      signalingTimer = null
    }
  }

  // ── FR-130 P1c — the hold (`rcSessionHold.ts`, spec §4.5) ──────────────
  /** A session the server called resumable rides out the loss of its control
   *  socket: `true` from the cut (this page's socket dropped, or
   *  `rc:session.detached`) to its outcome. The phase stays `connected`, so the
   *  stage stays mounted, and the chip reads `connected · server link down`. */
  const sessionHeld = ref(false)
  /** The held session a redial replaces: sent as `replaces` on every
   *  `rc:session.request` until one is answered, so the server ends it before
   *  its capacity gate (spec §4.4). Only a redial of a session the server
   *  called resumable sets it; `null` is today's request, byte for byte. */
  let replacesId: string | null = null
  /** `rc.resume`'s `gap_ms` for the hold in progress, and the paint path that
   *  answers for it. */
  let holdGap: RcHoldPaintGap | null = null
  let holdGapPath: 'webcodecs' | 'hevc' | 'vp9_444' | 'video' | null = null
  let holdHiddenAtCut = false
  /** The `<video>` path's frames, as the view's frame callback reports them. */
  const videoPaintMark = createPaintGapMark()
  const resumeRecordUploader = createResumeRecordUploader()
  const hold = createSessionHold({
    now: () => performance.now(),
    wallNow: () => Date.now(),
    setTimer: (fn, ms) => setTimeout(fn, ms),
    clearTimer: (t) => clearTimeout(t as ReturnType<typeof setTimeout>),
    socketUp: () => ws.status === 'connected',
    sendRejoin: (sid) => {
      console.info('[rc] FR-130: asking for the held session back (rc:session.rejoin)', sid)
      ws.sendRaw({ t: 'rc:session.rejoin', session_id: sid })
    },
    onStart: (sid) => onHoldStart(sid),
    onExpired: (s) => {
      console.warn('[rc] FR-130: no answer by the held session\'s deadline - closing the peer and redialing', s.sessionId)
      onHoldEnd(s)
      scheduleReconnect()
    },
  })

  /** The cut: ask the session's paint path how long ago it painted, and for
   *  the first frame after it. */
  function onHoldStart(sid: string) {
    sessionHeld.value = true
    holdHiddenAtCut = typeof document !== 'undefined' && document.visibilityState === 'hidden'
    const now = performance.now()
    holdGap = createHoldPaintGap(now)
    try {
      if (webcodecsWorker && webcodecsActive.value) {
        holdGapPath = 'webcodecs'
        webcodecsWorker.postMessage({ type: PAINT_GAP_MARK })
      } else if (hevcWorker && hevcActive.value) {
        holdGapPath = 'hevc'
        hevcWorker.postMessage({ type: PAINT_GAP_MARK })
      } else if (vp9_444Worker && vp9_444Active.value) {
        holdGapPath = 'vp9_444'
        vp9_444Worker.postMessage({ type: PAINT_GAP_MARK })
      } else {
        holdGapPath = 'video'
        holdGap.marked(videoPaintMark.mark(now))
      }
    } catch {
      /* a worker gone mid-post: the record says the gap is open */
    }
    refreshDegraded()
    console.info(
      '[rc] FR-130: holding the session through the loss of its control socket', sid,
      ws.status === 'connected' ? '(the device\'s dropped)' : '(this page\'s dropped)',
    )
  }

  /** The hold's outcome: its record, `rc.resume`, and the chip. */
  function onHoldEnd(s: RcHoldSummary) {
    sessionHeld.value = false
    const gap = holdGap?.read(performance.now()) ?? { gapMs: null, open: true }
    holdGap = null
    holdGapPath = null
    resumeRecordUploader.send({
      tenantId: expectedOrgTid(null, location.pathname) ?? lastConnectArgs?.orgId ?? null,
      agentOrgId: lastConnectArgs?.orgId ?? null,
      agentId: lastConnectArgs?.agentId ?? null,
      sessionId: s.sessionId,
      outcome: s.outcome,
      reason: s.reason,
      heldMs: s.heldMs,
      wsDownMs: s.wsDownMs,
      gapMs: gap.gapMs,
      gapOpen: gap.open,
      hidden: holdHiddenAtCut || (typeof document !== 'undefined' && document.visibilityState === 'hidden'),
    })
    refreshDegraded()
    const line = `[rc] FR-130: held ${s.heldMs} ms, ${s.outcome}${s.reason ? ` (${s.reason})` : ''}`
    if (s.outcome === 'resumed') console.info(line)
    else console.warn(line)
  }

  /** End the hold in progress, if one runs, as `ended` with `reason`. */
  function endHold(reason: string) {
    const s = hold.end(reason)
    if (s) onHoldEnd(s)
  }

  /** The chip now, rather than at the media watchdog's next tick. */
  function refreshDegraded() {
    if (phase.value !== 'connected') return
    degraded.value = classifyDegraded({
      pcState: pc?.connectionState ?? null,
      wsConnected: ws.status === 'connected',
      stallTicks,
      held: hold.holding(),
    })
  }

  /** FR-130 — a frame the `<video>` element presented (the view's frame
   *  callback): that path's half of `rc.resume`'s `gap_ms`. */
  function notePaint(nowMs: number = performance.now()) {
    if (restartingDevice.value) {
      restartingDevice.value = null
    }
    const closed = videoPaintMark.painted(nowMs)
    if (closed && holdGapPath === 'video') holdGap?.closed(closed.gapMs)
  }

  /** FR-130 — one end per session: the server's `rc:terminate` and the
   *  device's `rc:ended` may both say it, and the first one wins. */
  let endedSessionId: string | null = null
  function claimEnd(sid: string | null): boolean {
    if (!sid) return true
    if (endedSessionId === sid) return false
    endedSessionId = sid
    return true
  }

  /** FR-130 — `rc:ended` on the control channel: the session ended while the
   *  server could not tell this page, and the device says so peer to peer. The
   *  person at the device (Disconnect, the idle limit), or the server's end of
   *  a session the device holds (a kick, the maximum length, a refused claim).
   *  Classified as `rc:terminate` is: a retryable reason starts today's ladder,
   *  and a final one closes with no ladder and the replay arguments dropped,
   *  so a reload resumes nothing either. `fromPc`: the peer whose control
   *  channel said it; a channel this session no longer owns ends nothing. */
  function onDeviceEnded(
    reason: string,
    limit: string | null,
    fromPc: RTCPeerConnection | null,
    etaMs?: number | null,
    toVersion?: string | null,
  ) {
    if (fromPc !== pc || phase.value === 'idle' || phase.value === 'closed' || phase.value === 'error' || phase.value === 'reconnecting') return
    if (!claimEnd(sessionId.value)) return
    endHold(reason)
    const action = terminateAction({
      phase: phase.value,
      retryable: isRetryableTerminateReason(reason, limit),
      canReplay: !!lastConnectArgs,
    })
    if (action === 'reconnect') {
      if (limit === 'restart') {
        noteRestartContinuity(sessionId.value, {
          etaMs: etaMs ?? 5_000,
          toVersion: toVersion ?? null,
        })
      } else if (reason === 'agent_disconnect') {
        noteRestartContinuity(sessionId.value)
      }
      console.info('[rc] FR-130: the device ended the session (rc:ended', reason, ') - auto-reconnecting')
      scheduleReconnect({ notifyServer: false })
      return
    }
    console.info('[rc] FR-130: the device ended the session (rc:ended', reason, ') - not reconnecting')
    phase.value = 'closed'
    if (endedByHost(reason)) endedBy.value = 'host'
    cancelReconnect()
    clearRestartContinuity()
    lastConnectArgs = null
    replacesId = null
    const friendly = friendlyEndReason(reason, limit)
    if (friendly) error.value = friendly
    teardown()
  }

  /** (Re-)arm the signalling stuck-detector for the CURRENT phase.
   *  FR-22 - the bound is per-phase (`signalingTimeoutFor`): 'requesting'
   *  waits on ONE server hop, 'negotiating' waits on ICE, and guarding
   *  the first with the second's number is what made a lost request cost
   *  15 s. NOT 'awaiting_consent' - the server owns that timeout.
   *  Call AFTER assigning `phase.value`, so the bound matches the wait. */
  function armSignalingTimeout() {
    clearSignalingTimeout()
    const stuckIn = phase.value
    const bound = signalingTimeoutFor(stuckIn)
    if (bound === null) return
    signalingTimer = setTimeout(() => {
      signalingTimer = null
      // Re-read the phase: it may have advanced since we armed, in which
      // case a later arm owns that wait and this timer is stale.
      if (phase.value !== stuckIn) return
      console.warn('[rc] signalling stuck in', stuckIn, 'for', bound, 'ms - retrying')
      // FR-22 - an abandoned attempt is the informative one: its MISSING
      // mark names the exact step that never completed, which is what
      // distinguishes a half-open agent WS from a cross-pod split.
      logConnectTiming('abandoned')
      if (lastConnectArgs) scheduleReconnect()
      else failWith('connection timed out', 'connection_timed_out')
    }, bound)
  }

  function stopMediaWatchdog() {
    if (watchdogTimer !== null) {
      clearInterval(watchdogTimer)
      watchdogTimer = null
    }
    stallTicks = 0
    deadTicks = 0
    lastMediaProgress = { rtpBytes: 0, vp9Frames: 0, hevcFrames: 0 }
    lastTransportBytes = 0
    recoveryLadder.reset()
    recoveryTier.value = 0
    degraded.value = null
  }

  /**
   * Detect the silent-wedge failure mode: pc still reports
   * 'connected' but no media has advanced for seconds (agent-side
   * pipeline death, WS displacement with a zombie peer, one-way
   * network failure). Progress = ANY of: inbound RTP bytes (classic
   * <video> + WebCodecs paths), VP9-444 DC frames, HEVC DC frames.
   * Wave 2: climbs Tier 1 keyframe -> Tier 2 decoder-reset ->
   * Tier 3 ICE restart -> Tier 4 make-before-break standby handover ->
   * reconnect, while suppressing recovery on stationary 0 fps desktops.
   */
  function startMediaWatchdog() {
    if (watchdogTimer !== null) return
    stallTicks = 0
    deadTicks = 0
    recoveryLadder.reset()
    recoveryTier.value = 0
    lastMediaProgress = { rtpBytes: statsPrevBytes, vp9Frames: 0, hevcFrames: 0 }
    lastTransportBytes = statsTransportBytes
    // FR-93 P5f — when the interval this tick counts began (see advanceEndsWait).
    let tickFromMs = Date.now()
    watchdogTimer = setInterval(() => {
      const intervalFromMs = tickFromMs
      tickFromMs = Date.now()
      if (phase.value !== 'connected') return
      const cur = {
        rtpBytes: statsPrevBytes,
        vp9Frames: vp9_444FramesDecoded.value,
        hevcFrames: hevcFramesDecoded.value,
      }
      const advanced = mediaAdvanced(lastMediaProgress, cur, sessionDecodeRecover)
      lastMediaProgress = cur
      if (advanced) {
        workerDecodeStalled = false
      }
      if (advanced && !mediaEverFlowed) {
        mediaEverFlowed = true
        deadAirStreak.value = 0
        reconnectAttempt.value = 0
      }
      if (
        mediaWaiting.value !== null
        && advanceEndsWait(advanced, intervalFromMs, mediaWaitingSinceMs)
      ) mediaWaiting.value = null
      const agentSaidNoPixels =
        mediaUnavailable.value !== null || agentIsWaiting(mediaWaiting.value, Date.now())

      const nowPerf = performance.now()
      const transportAdvanced = statsTransportBytes > lastTransportBytes
      lastTransportBytes = statsTransportBytes
      const controlRecentlyAlive =
        lastControlOrCursorInboundMs > 0 && nowPerf - lastControlOrCursorInboundMs <= 3500
      const transportAlive = transportAdvanced || controlRecentlyAlive
      const hasCustomDecoder = Boolean(hevcWorker || vp9_444Worker)
      // Respect a stationary 0 fps desktop: once media has flowed and the
      // transport is still alive (clock/RTCP/control keepalives) with no
      // decode-stall reported and no recent un-answered user input, suppress
      // spurious keyframe/reset/ICE/standby escalations.
      const stationary =
        agentSaidNoPixels
        || (
          mediaEverFlowed
          && !advanced
          && transportAlive
          && !workerDecodeStalled
          && (lastUserInputSentAtMs === 0 || nowPerf - lastUserInputSentAtMs > 1500)
        )

      stallTicks = nextStallTicks(stallTicks, advanced, stationary)
      deadTicks = nextDeadTicks(deadTicks, advanced, transportAdvanced, stationary)
      degraded.value = classifyDegraded({
        pcState: pc?.connectionState ?? null,
        wsConnected: ws.status === 'connected',
        stallTicks: deadTicks,
        held: hold.holding(),
      })

      const ladderAction = recoveryLadder.evaluate({
        nowMs: nowPerf,
        mediaAdvanced: advanced,
        transportAlive,
        stationary,
        hasCustomDecoder,
        standbySupported: !externalMode && !sharedMode && !!lastConnectArgs && ws.status === 'connected',
      })
      recoveryTier.value = recoveryLadder.currentTier
      if (ladderAction === 'keyframe') {
        console.info('[rc] recovery tier 1 (keyframe): media stalled', Math.round(recoveryLadder.stalledMs(nowPerf)), 'ms — requesting rc:keyframe')
        requestKeyframe()
      } else if (ladderAction === 'decoder-reset') {
        console.warn('[rc] recovery tier 2 (decoder-reset): resetting active custom decoder in place')
        resetActiveDecoder()
      } else if (ladderAction === 'standby-handover') {
        console.warn('[rc] recovery tier 3 (standby-handover): launching make-before-break standby peer')
        startStandbyHandover()
      } else if (ladderAction === 'reconnect') {
        console.warn('[rc] recovery exhausted tiers 1-3 — re-creating session')
        sendSessionQuality({ escaped: true, escapeReason: 'media_stall' })
        scheduleReconnect()
      }
    }, RC_WATCHDOG_TICK_MS)
  }
  /**
   * Whether the agent has signalled (over the `control` data channel)
   * that the host's input desktop has transitioned to `winsta0\Winlogon`
   * (lock screen / UAC consent / secure attention sequence). The
   * lock-overlay frame on the video track already shows the visual
   * state; this flag is a separate machine-readable signal so the
   * viewer can render a toolbar badge that's visible even when the
   * video element is scrolled out of view.
   *
   * Stays false on agents older than 0.2.2 (which never emit the
   * message); the flag remains coherent because falling back to
   * always-false matches the pre-overlay behaviour for those agents.
   */
  const hostLocked = ref(false)
  /** FR-120 — the agent said this host's desktop could not be kept up
   *  (`rc:desktop_note`); shown above the picture until dismissed. */
  const desktopNote = ref<{ code: string; text: string } | null>(null)
  /** FR-97 P3b — what the host says its lock screen does with input: a Linux
   *  lock screen TAKES it (captured and typed into like any other screen), so
   *  the chip must not say input is suppressed; a Mac's is `unknown` (P2d-1).
   *  `suppressed` from Windows and older agents. */
  const hostLockedInput = ref<HostLockedInput>('suppressed')
  /** FR-92 — the device's keep-busy state; `null` until an agent that has
   *  the feature says something (older agents never do). */
  const keepBusy = ref<KeepBusyState | null>(null)
  /** FR-108 — the device's answer to this session's latest display-match
   *  request; `null` until it answers (agents before FR-108 never do). */
  const displayMatchState = ref<DisplayMatchState | null>(null)
  /** rc.227 — the remote host's keyboard-layout state, pushed by
   *  Windows agents as `rc:layout` over the control DC (on change;
   *  first snapshot arrives with the first input event). Null on old
   *  agents / non-Windows hosts — the layout chip + picker self-hide.
   *  `installed` entries are `(opaque 8-hex HKL, BCP-47 tag)`. */
  const remoteLayout = ref<{
    activeHkl: string
    activeTag: string
    installed: { hkl: string; tag: string }[]
  } | null>(null)
  /** True while `navigator.keyboard.lock()` is active (locked
   *  fullscreen). Drives the aggressive preventDefault policy in
   *  `attachInput` (every forwarded key suppresses its local default
   *  so Alt+Tab / Win / Ctrl+W act on the remote) and relaxes the
   *  pointer-inside gates on the Ctrl+V/Ctrl+C interceptors + the
   *  SAS chord. */
  const keyboardLockActive = ref(false)

  /** Engage the Keyboard Lock API (call on entering fullscreen).
   *  Resolves `true` when the lock took. Never awaited inline by the
   *  fullscreenchange handler — a hung promise must degrade to legacy
   *  behavior, not block. */
  async function enableKeyboardLock(): Promise<boolean> {
    if (!isKeyboardLockSupported()) return false
    const kb = (globalThis.navigator as Navigator & {
      keyboard?: { lock?: (k?: string[]) => Promise<void>; unlock?: () => void }
    }).keyboard
    try {
      // No args = capture ALL capturable keys, incl. Alt+Tab, Win,
      // Ctrl+W, Escape. (Esc stays exitable via press-and-hold —
      // browser-level gesture, not cancellable by pages.)
      await kb!.lock!()
      keyboardLockActive.value = true
      return true
    } catch {
      // Permissions-policy iframe, non-secure context, platform quirk.
      keyboardLockActive.value = false
      return false
    }
  }

  /** Release the Keyboard Lock (fullscreen exit / disconnect /
   *  unmount). Idempotent. */
  function disableKeyboardLock() {
    try {
      const kb = (globalThis.navigator as Navigator & {
        keyboard?: { unlock?: () => void }
      }).keyboard
      kb?.unlock?.()
    } catch {
      /* noop */
    }
    keyboardLockActive.value = false
  }
  /** rc.87 — the agent's real encoder (codec/encoder/hardware/chroma),
   *  reported over the control DC by the FFmpeg DC pump. Null until
   *  the agent sends `rc:video-info` (legacy track + libvpx paths
   *  don't send it yet → badge falls back to a selection-derived
   *  label). The stats badge reads this for an honest readout. */
  const videoInfo = ref<RcVideoInfo | null>(null)
  /** FR-80 — set when the agent tells us it cannot capture; cleared on every
   *  new connect so a fixed host stops showing yesterday's reason. */
  const mediaUnavailable = ref<RcMediaUnavailable | null>(null)
  /** FR-97 P3c-1 — set when the agent says this session's audio track carries
   *  no sound; cleared on every new connect, like `mediaUnavailable`. */
  const audioUnavailable = ref<RcAudioUnavailable | null>(null)
  /** FR-93 P1 — set when the agent says this session's input will not reach
   *  the whole desktop; cleared on every new connect, like `mediaUnavailable`. */
  const inputReach = ref<RcInputReach | null>(null)
  /** FR-101 P4b-2b — when the device's idle limit will end this session, on
   *  this browser's clock (`rc:idle`), or `null` with no warning standing.
   *  Cleared by the device's own withdrawal, by any input sent from here, and
   *  on every new connect. */
  const idleEndsAt = ref<number | null>(null)
  /** FR-93 P2d-2 — set while the agent says its capture waits for the person
   *  at the screen. Cleared by the first frame, by `rc:media-unavailable` (the
   *  wait ended without an answer, and that message says why), and on every
   *  new connect. */
  const mediaWaiting = ref<RcMediaWaiting | null>(null)
  /** FR-93 P5f — when the latest notice arrived, on this browser's clock: only
   *  a frame after it ends the wait (`advanceEndsWait`). */
  let mediaWaitingSinceMs = 0
  /** FR-80 — the WebCodecs config string the active DataChannel decoder was
   *  built with (`avc1.640034`, `av01.0.13M.08`, …). The pill's honest label
   *  until `rc:video-info` names the agent's real encoder. */
  const dcDecoderCodec = ref<string | null>(null)
  /** P6 — the agent's InputArbiter state (participants, mode, floor
   *  holder). Null until the first `rc:control.state` broadcast; old
   *  agents never send it, so the multi-user UI self-hides. */
  const controlState = ref<RcControlState | null>(null)
  /** 0.5.0 — On a silent monitor viewer: whether THIS admin session is the
   *  agent-acknowledged owner of active takeover control (strictly derived from
   *  authoritative `rc:control.state` `adminTakeoverHolder`). */
  const adminTakeoverActive = computed(
    () =>
      silentMonitor &&
      Boolean(sessionId.value) &&
      controlState.value?.adminTakeover === true &&
      controlState.value?.adminTakeoverHolder === sessionId.value,
  )
  /** 0.5.0 — On a silent monitor viewer: true when a DIFFERENT administrator
   *  currently holds takeover control on this target device. */
  const adminTakeoverOtherHolder = computed(
    () =>
      silentMonitor &&
      controlState.value?.adminTakeover === true &&
      Boolean(controlState.value?.adminTakeoverHolder) &&
      controlState.value?.adminTakeoverHolder !== sessionId.value,
  )
  /** 0.5.0 — On a regular controller: true while an administrator has taken
   *  over control, switching this controller to view-only mode. */
  const adminTakenOver = computed(
    () => !silentMonitor && controlState.value?.adminTakeover === true,
  )
  /** P6 — ghost cursors: other sessions' pointers keyed by session hex. */
  const peerCursors = ref<Record<string, PeerCursor>>({})
  /**
   * Current input desktop name reported by the SYSTEM-context
   * worker (agents 0.3.0+) via the `rc:desktop_changed` control-DC
   * message. `'Default'` is the normal interactive desktop;
   * `'Winlogon'` (or `'Screen-saver'`, etc.) means the operator
   * is on a secure desktop. Older agents never emit the message;
   * the ref stays at `'Default'` and the viewer renders no
   * secondary chip.
   */
  const currentDesktop = ref<string>('Default')
  /**
   * rc.23 — diagnostic surface for the `rc:logs-fetch` round-trip.
   * `agentLogs` holds the last reply (or null if no fetch has run);
   * `agentLogsLoading` flips true while a request is in flight.
   * Operator drives via `fetchAgentLogs(linesCount)` from the UI.
   */
  const agentLogs = ref<RcLogsFetchReply | null>(null)
  const agentLogsLoading = ref(false)
  // rc.NEXT — remote app selection & launch (virtual-desktop hosts).
  const remoteWindows = ref<RcWindowEntry[]>([])
  const launchableApps = ref<RcLaunchable[]>([])
  // FR-56 P2 - what the last listing could and could not enumerate. `null`
  // means the agent predates P2, which is NOT the same as "nothing unlisted".
  const appsCoverage = ref<RcAppsCoverage | null>(null)
  const appsLoading = ref(false)
  const appsError = ref<string | null>(null)
  /** Capability truth: null = unknown (never asked); set from the first
   *  list reply's `supported` field, or flipped false by a request
   *  timeout (an agent too old to speak rc:apps.*). */
  const appsSupported = ref<boolean | null>(null)
  /** id→resolver map for interleaved list/focus/launch round-trips
   *  (mirrors `pendingDirRequests`). */
  const pendingAppsRequests = new Map<
    string,
    {
      resolve: (r: RcAppsListReply | RcAppsActionReply) => void
      reject: (e: Error) => void
      timer: ReturnType<typeof setTimeout>
    }
  >()
  function settleAppsRequest(id: string) {
    const p = pendingAppsRequests.get(id)
    if (!p) return null
    clearTimeout(p.timer)
    pendingAppsRequests.delete(id)
    return { resolve: p.resolve, reject: p.reject }
  }
  let nextAppsReqId = 1
  function makeAppsReqId(): string {
    return `apps-${Date.now().toString(36)}-${nextAppsReqId++}`
  }
  /**
   * Single-flight promise resolver — when set, the next
   * `rc:logs-fetch.reply` arriving over the control DC resolves it.
   * Set inside `fetchAgentLogs()`, cleared in the onmessage handler.
   * Subsequent rapid calls cancel the pending promise (reply may
   * still arrive and is dropped silently).
   */
  let pendingLogsResolver: ((reply: RcLogsFetchReply) => void) | null = null
  /**
   * rc.24 — accumulator for the streamed `rc:logs-fetch.reply.{start,chunk,end}`
   * envelope sequence. `null` outside of an active stream;
   * populated by the `start` handler and finalised by `end`. Only
   * one stream-in-flight at a time (single-flight, matched by
   * `pendingLogsResolver`); a second `start` mid-stream would
   * silently clobber the prior accumulator.
   */
  let streamingLogsAcc: RcLogsFetchReply | null = null
  const remoteStream = ref<MediaStream | null>(null)
  /** Set once we've received at least one video/audio track. False until
   *  the agent attaches media (the native agent currently does not). */
  const hasMedia = ref(false)
  /** Live inbound-RTP stats: bitrate, fps, codec. Zero until the first
   *  two polls land (we need two snapshots to derive bitrate). */
  const stats = ref<RcStats>({ ...EMPTY_STATS })
  // e2e hook (FR-61): the live stats ref — a path-agnostic "frames are
  // flowing" oracle (fps/bitrate update on the RTP path AND every DC pump,
  // where inbound-rtp getStats is silent).
  ;(window as unknown as Record<string, unknown>).__meshharbor_remote_stats = stats
  /** Remote cursor state. `pos` = null → hide the overlay + fall back
   *  to the initials badge. Shape bitmaps are cached so the canvas
   *  paint is just a `drawImage`. */
  const cursor = ref<RcCursor>({ pos: null, shapes: new Map() })
  /** Controller's quality preference, persisted in localStorage. Sent to
   *  the agent over the `control` data channel whenever the user changes
   *  it *or* the channel first opens. */
  const quality = ref<RcQuality>(readStoredQuality())
  /** rc.199 — the viewer "Priority" dial (per-session; persisted). Sent to the
   *  agent over the control DC on change and on channel open. Supersedes the
   *  old Quality dropdown in the UI (which only shadowed AIMD/REMB); the
   *  underlying `quality` ref + `rc:quality` sender are kept for back-compat. */
  const priority = ref<RcPriority>(readStoredPriority())
  /** loopback-TURN corp-relay (Phase 2; default ON since 2026-08-02). When on,
   *  `connect()` probes the local agent's loopback TURN and relays through it
   *  if present — bypasses the capped far-coturn relay on corp networks. */
  const localRelayEnabled = ref<boolean>(readStoredLocalRelay())
  /** Optional codec override. `null` = let the agent pick from the full
   *  intersection; `'h265'` = only advertise H.265 + H.264 fallback to
   *  the agent so AV1 can't win. Useful for A/B comparisons
   *  ("is HEVC actually better than H.264 on this link?"). Persisted
   *  to localStorage so the choice survives a page reload. */
  const preferredCodec = ref<RcPreferredCodec | null>(readStoredPreferredCodec())
  /** How the remote video is rendered inside the viewer stage. See
   *  `RcScaleMode`. Persisted per-browser in localStorage. */
  /** Persisted `RcScaleMode` in localStorage. */
  const scaleMode = ref<RcScaleMode>(readStoredScaleMode())
  /** GhostDesk-style pointer auto-pan in overflow modes (`original` / `custom`). */
  const scrollAuto = ref<boolean>(readStoredScrollAuto())
  /** Percent for `scaleMode === 'custom'`. Range 5-1000, clamped at
   *  read/write time. */
  const scaleCustomPercent = ref<number>(readStoredScalePct())
  /** Remote capture/encode resolution choice. Persisted per-agent
   *  (keyed on `agentId` after `connect()`) only when explicitly chosen
   *  by the user. Starts at `{mode:'fit'}` and narrows when `connect()`
   *  supplies the real agent id. */
  const resolution = ref<RcResolutionSetting>({ mode: 'fit' })
  // Tracks the last agentId we loaded + persist under. Set in connect().
  let resolutionAgentId: string | null = null
  // Latest live stage dimensions × DPR reported by the view (used to seed
  // `fit` mode without marking the setting as a manual localStorage pick).
  let latestFitDims: { width: number; height: number } | null = null
  /** FR-119 P1 — the frame rate this viewer asks for (`rc:fps`), remembered per
   *  browser. Sent only to an agent advertising `fps-high`. */
  const frameRate = ref<FrameRate>(readStoredFrameRate())
  /** FR-119 P1 — the picker's options for the connected agent. P2b-3: a rate
   *  above the host screen's refresh rate is disabled, once the agent says
   *  what that is. */
  const frameRateChoices = computed(() =>
    frameRateOptions(agent?.value?.capabilities?.video, hostRefreshHzOf(videoInfo.value)),
  )
  /** Per-agent codec override bookkeeping — set in connect(), cleared in
   *  disconnect() so an idle post-session global pick can't silently write
   *  the last agent's override. */
  let codecAgentId: string | null = null
  let codecUserPickedThisSession = false
  /** The DC transport this session REQUESTED (agent-caps-gated), or null for
   *  the legacy RTP track. Set per connect(); gates the RTP-track WebCodecs
   *  transform machinery, whose "webcodecs path skipped" warnings are
   *  misleading noise on DC sessions (the track is a dormant placeholder
   *  there — the DC worker path IS WebCodecs; field 2026-07-28). */
  let sessionDcTransport: string | null = null
  /** FR-77 — the chroma format the current session's cell runs in, so a
   *  decode failure is remembered against the right cell (`hevc:yuv444`
   *  failing must not ban HEVC 4:2:0). Set where the request is built. */
  let sessionCellChroma: 'yuv420' | 'yuv444' = 'yuv420'
  /** FR-17 — true when THIS session negotiated per-chunk framing: the
   *  agent advertised `chunk-framing` in `AgentCaps.video` and we asked
   *  for it in `rc:session.request`. Read by `startVp9_444Path` /
   *  `startHevcPath` when they hand the worker its `init-canvas`, so the
   *  parse side can never be enabled without the request side having
   *  been sent — an unframed stream parsed as framed is garbage, not a
   *  degraded picture, so the two must move together. */
  let sessionChunkFraming = false
  /** Wave 2 — per-session negotiated capability gates (`AgentCaps` gated;
   *  older agents lacking these strings preserve 100% legacy behavior). */
  let sessionDcFec = false
  let sessionLosslessTiles = false
  let sessionFrameTelemetry = false
  let sessionCursorClip = false
  /** FR-131 P2 (upstream FR-135 R1) — true when THIS session recovers a decode
   *  error in place (`workers/rc-decode-recovery.ts`), which is all of them
   *  unless this browser set `meshharbor-rc-decode-recover=0`. Resolved beside
   *  `sessionChunkFraming`; the data-channel workers get it in `init-canvas`,
   *  and the media watchdog reads it for what counts as progress. */
  let sessionDecodeRecover = false
  /** FR-16 L4 — how THIS session times input to photon, if at all:
   *  `probe` when the knob `meshharbor-rc-bench=1` is set AND the agent
   *  advertised `bench` in `AgentCaps.video`; `target` when the knob says
   *  `target` (a `meshharbord probe-target` window on the host paints the
   *  answers). Resolved beside `sessionChunkFraming`, before any worker gets
   *  its `init-canvas`, which carries `sessionBench`. */
  let sessionBenchMode: BenchMode | null = null
  let sessionBench = false
  let benchProber: BenchProber | null = null
  let videoBench: VideoBenchSampler | null = null
  /** The element `attachInput` was given: the `<video>` the bench sampler
   *  reads on the plain RTP path lives inside it. */
  let benchSurface: HTMLElement | null = null
  const l4Uploader = createL4Uploader()
  // rc.190 (A1) — true once the USER changed resolution this session, so
  // connect()'s per-agent restore doesn't clobber a pre-connect pick.
  let resolutionUserPickedThisSession = false

  /** Viewer render path. `video` goes through `<video>` + the browser's
   *  jitter buffer; `webcodecs` uses the Worker + VideoDecoder + canvas
   *  path that bypasses it. Persisted per-browser; defaults to `video`
   *  so the feature stays opt-in while we bed it in. */
  const renderPath = ref<RcRenderPath>(readStoredRenderPath())
  /** Preferred video transport. `webrtc` is the legacy default; the
   *  user opts in to `data-channel-vp9-444` when they want crystal-
   *  clear 4:4:4 text rendering. The actual negotiation is done on
   *  the agent: this ref is only consulted at `connect()` time, the
   *  agent reads `preferred_transport` and intersects it with its
   *  own `AgentCaps.transports`. Persisted per-browser. */
  const videoTransport = ref<RcVideoTransport>(readStoredVideoTransport())
  /** Opt-in "receive host audio" preference (per-browser, persisted).
   *  When true `connect()` adds a `recvonly` audio transceiver AND sets
   *  `audio_enabled: true` on the request; the received Opus track is
   *  played through a dedicated `<audio>` sink (the `<video>` element
   *  stays `muted` since video may travel over the DataChannel/canvas
   *  path). Only takes effect on the next `connect()` — matching the
   *  video-transport toggles. Graceful no-op when the agent doesn't
   *  advertise `"opus"`. */
  const audioEnabled = ref<boolean>(readStoredAudioEnabled())
  /** The received host-audio track, wrapped in its OWN MediaStream so
   *  it never clobbers `remoteStream` (which the `<video>` element
   *  binds to). Set in `pc.ontrack` for `kind === 'audio'`; the view
   *  binds it to a hidden `<audio autoplay>` element. Null until an
   *  audio track arrives. */
  const remoteAudioStream = ref<MediaStream | null>(null)
  /** True when a received audio track could NOT be auto-played because
   *  the browser blocked autoplay-with-sound (no prior user gesture on
   *  the page). The view surfaces a one-click "unmute" affordance that
   *  calls `resumeAudioPlayback()`. Reset to false once playback
   *  succeeds or audio tears down. */
  const audioAutoplayBlocked = ref<boolean>(false)
  /** rc.62 — VP9 chroma preference (per-browser, persisted). When set
   *  to `'yuv420'` or `'yuv444'` the value is sent as `chroma_pref` in
   *  the `rc:session.request` payload; the agent's VP9-444 encoder
   *  uses it instead of its `MESHHARBORD_VP9_CHROMA` env var. When
   *  `'auto'` (default), the field is omitted and the agent uses its
   *  own configured default. */
  const vp9Chroma = ref<Vp9ChromaPref>(readStoredVp9Chroma())
  /** Whether VP9 profile 1 (8-bit 4:4:4) decode is supported on this
   *  browser. Resolved asynchronously by `isVp9_444DecodeSupported()`
   *  in `connect()` (and re-checked once on first composable use, so
   *  the UI can disable the toolbar toggle when unsupported). The UI
   *  reads this; an unset/false value means the data-channel transport
   *  is unavailable regardless of the user's stored preference. */
  const vp9_444Supported = ref<boolean>(false)
  // Kick off the async probe immediately. We only need the answer at
  // connect() time so the await isn't latency-critical, but resolving
  // it eagerly lets the UI disable the toolbar toggle on browsers
  // that lack VP9 profile 1 support.
  void isVp9_444DecodeSupported().then((ok) => { vp9_444Supported.value = ok })
  /** rc.190 — whether WebCodecs AV1 decode is available here (dav1d SW
   *  ships in Chromium, so ~always true on Chrome). Gates the AV1
   *  toggle; the HW-vs-SW truth is `viewerDecodeHw` below. */
  const av1Supported = ref<boolean>(false)
  void isAv1DecodeSupported().then((ok) => { av1Supported.value = ok })
  /** rc.190 — whether THIS viewer decodes the active session's codec in
   *  hardware (MediaCapabilities `smooth && powerEfficient` at pick
   *  time). `null` = unknown / webrtc path. Surfaces the viewer half of
   *  the HW×HW story in the stats HUD, next to the agent-side
   *  `hardware` flag from `rc:video-info`. */
  const viewerDecodeHw = ref<boolean | null>(null)
  /** Whether this browser actually supports the WebCodecs path. UI
   *  reads this to disable the toggle when the APIs aren't present
   *  (Firefox, Safari < 17, old Chromium). */
  const webcodecsSupported = ref<boolean>(isWebCodecsSupported())
  /** The `<canvas>` the view renders into when `renderPath === 'webcodecs'`
   *  and the session is active. The view writes this ref on mount; the
   *  composable reads it in `pc.ontrack` to transfer control to the
   *  worker. Null in `video` mode. */
  const webcodecsCanvasEl = ref<HTMLCanvasElement | null>(null)
  /** Unified intrinsic dimensions of the rendered remote frame. Driven
   *  by `<video>.onresize` in classic mode and by worker `first-frame`
   *  messages in webcodecs mode. The view reads this for `custom`/`original`
   *  scale styling + input coord math — one source of truth that works
   *  across both paths. */
  const mediaIntrinsicW = ref(0)
  const mediaIntrinsicH = ref(0)
  watch(mediaIntrinsicW, (w) => {
    if (w > 0 && connectTiming && !connectTiming.done()) {
      markConnect('first_frame')
      logConnectTiming('first-frame')
    }
  })
  // WebCodecs runtime handles. Created on track-attach, destroyed in
  // teardown(). Tracked here rather than scoped inside ontrack so
  // teardown() can reliably stop the worker on disconnect.
  let webcodecsWorker: Worker | null = null
  /** `true` once the WebCodecs transform is successfully installed
   *  on the receiver AND we're committed to painting to the canvas.
   *  Stays `false` when we fall back (HEVC, missing API, worker
   *  ctor failure, transferControlToOffscreen throw). The VIEW
   *  reads this (not the `renderPath` preference) to decide which
   *  element to mount — so an HEVC session under renderPath='webcodecs'
   *  correctly renders the `<video>` rather than a permanent black
   *  canvas. */
  const webcodecsActive = ref(false)

  // P7 — FSR sharpening (see rc-fsr-render.ts). `sharpenMode` is the live
  // setting (persisted + posted to whichever DC worker is active);
  // `renderInfo` mirrors the worker's 1 s stats (active render path +
  // actual backing size) for the stats pill ("· FSR") and the diag HUD.
  const sharpenMode = ref<SharpenMode>(storedSharpenMode())
  const renderInfo = ref<{ mode: string; w: number; h: number } | null>(null)
  let vp9ViewportCleanup: (() => void) | null = null
  let hevcViewportCleanup: (() => void) | null = null

  function setSharpenMode(m: SharpenMode) {
    const mode = normalizeSharpenMode(m)
    sharpenMode.value = mode
    persistSharpenMode(mode)
    const worker = hevcWorker ?? vp9_444Worker
    if (worker) {
      try {
        worker.postMessage({ type: 'render-mode', sharpen: mode })
      } catch {
        /* worker torn down mid-change */
      }
    }
  }

  /** P7 — fold the worker stats' render fields into `renderInfo`. */
  function updateRenderInfo(m: { render?: string; renderW?: number; renderH?: number }) {
    if (typeof m.render === 'string') {
      renderInfo.value = {
        mode: m.render,
        w: typeof m.renderW === 'number' ? m.renderW : 0,
        h: typeof m.renderH === 'number' ? m.renderH : 0,
      }
    }
  }

  // Phase Y.3: VP9-444 over DataChannel pipeline. Independent of the
  // RTCRtpScriptTransform path above — uses its OWN worker
  // (rc-vp9-444-worker.ts) fed off `video-bytes` DC binary messages.
  let vp9_444Worker: Worker | null = null
  let vp9SurfaceGen = 0
  /** `true` once the worker has been spun up and the DC opened. The
   *  view (Y.4) reads this to swap a `<canvas>` in for the `<video>`
   *  element, mirroring how `webcodecsActive` drives the WebCodecs
   *  path. Stays `false` when the user didn't opt in OR the agent
   *  doesn't honour the transport (no DC ever arrives → flag never
   *  flips). */
  const vp9_444Active = ref(false)
  /** Number of decoded VP9-444 frames so far. Surfaced to the view
   *  for diagnostics and used by tests to assert end-to-end decode
   *  succeeded. */
  const vp9_444FramesDecoded = ref(0)
  /** Rolling-window stats from the VP9-444 worker (rc.35). Bitrate is
   *  delivered-bytes/sec at the SCTP-receive boundary (post-network,
   *  pre-decode), so it shows the actual link throughput including
   *  any AIMD-driven adjustments. width/height reflect the latest
   *  decoded VideoFrame dims. Updated every ~1 s by the worker;
   *  the view's HUD reads these directly. */
  const vp9_444Stats = ref<{
    bitrateBps: number
    fps: number
    width: number
    height: number
    bytesReceivedTotal: number
  }>({ bitrateBps: 0, fps: 0, width: 0, height: 0, bytesReceivedTotal: 0 })
  /** The visible `<canvas>` the view paints VP9-444 frames into. The
   *  view writes this on mount; the composable picks it up and
   *  posts `init-canvas` to the worker. Null until the view
   *  provides a canvas — Y.3 ships without view-side wiring, so
   *  bytes flow + decode happens against a synthetic OffscreenCanvas
   *  instead. */
  const vp9_444CanvasEl = ref<HTMLCanvasElement | null>(null)

  // rc.78 — HEVC over DataChannel pipeline (Option B). Sibling to the
  // VP9-444 pipeline above; shares the `video-bytes` DC label (the
  // agent emits HEVC OR VP9-444 there based on negotiated_transport,
  // never both). Independent worker because the codec string +
  // decoder configure differ, and we want a clean failure isolation
  // boundary if one path regresses.
  let hevcWorker: Worker | null = null
  let hevcSurfaceGen = 0
  /** Whether HEVC decode is supported on this browser. Probe runs
   *  once on composable construction (and re-checks in connect()).
   *  HEVC has NO software fallback in WebCodecs — Linux Chromium
   *  and corporate-policy boxes return false here, and the connect
   *  path falls back to VP9-444-DC or webrtc. */
  const hevcSupported = ref<boolean>(false)
  void isHevcDecodeSupported().then((ok) => {
    hevcSupported.value = ok
  })
  /** DC transports whose worker FAILED before decoding a single frame this
   *  page-lifetime — i.e. the pre-connect probe said yes and the real
   *  decoder said no (`isConfigSupported` can lie: Chrome 148 accepted
   *  vp09.01 then rejected the first frame; Edge accepts probes its
   *  enterprise policy later refuses). Without this memory the reconnect
   *  ladder re-ran the SAME rank, re-picked the SAME transport and went
   *  black forever — the probe result hadn't changed, only reality had.
   *  Consulted by connect() (auto-rank inputs AND the explicit picks, which
   *  fall through to their existing fallback chains). Deliberately never
   *  cleared: a decoder that rejected real bytes once will reject them
   *  after the next probe too; a page reload starts fresh.
   *  `Set<string>` (not RcVideoTransport): the vp9-worker ban site keys by
   *  `sessionDcTransport`, which is a plain string. */
  const failedDcTransports = new Set<string>()
  /** A live `rc:video-info` said this host's software VP9 4:4:4 cannot keep
   *  up even at its smallest size: the automatic pick leaves it from now on
   *  (this page), and the session in progress reconnects once on H.264. */
  let liveVp9SwSustainFps: number | undefined
  /** P7 — whether this browser decodes HEVC Rext 4:4:4 (narrow: Chrome ≥137
   *  + NV driver ≥572.16, or Intel Gen11+ ≥117). Gates the "HEVC · crisp
   *  text (4:4:4)" picker entry together with the agent's `hevc_chroma`. */
  const hevcRextSupported = ref<boolean>(false)
  void isHevcRextDecodeSupported().then((ok) => {
    hevcRextSupported.value = ok
  })
  /** FR-77 P3b — whether this browser's VideoDecoder accepts H.264 High 4:4:4 (software decode). */
  const h264High444Supported = ref<boolean>(false)
  void isH264High444DecodeSupported().then((codec) => {
    h264High444Supported.value = codec !== null
  })
  /** `true` once the HEVC worker has been spun up and the DC opened.
   *  Same semantics as `vp9_444Active`. */
  const hevcActive = ref(false)
  /** Number of decoded HEVC frames so far. */
  const hevcFramesDecoded = ref(0)
  /** Rolling-window stats from the HEVC worker. Same shape as the
   *  VP9-444 stats so the view's HUD code is shared. */
  const hevcStats = ref<{
    bitrateBps: number
    fps: number
    width: number
    height: number
    bytesReceivedTotal: number
  }>({ bitrateBps: 0, fps: 0, width: 0, height: 0, bytesReceivedTotal: 0 })
  /** The visible `<canvas>` the view paints HEVC frames into. View
   *  writes this on mount; composable posts `init-canvas` to the
   *  worker. Null until view-side wiring lands (rc.79+); rc.78 ships
   *  with synthetic OffscreenCanvas so bytes still flow + decode
   *  happens for verification. */
  const hevcCanvasEl = ref<HTMLCanvasElement | null>(null)

  /** P1 — latest per-hop diagnostics window from the active decode worker
   *  (null until the first stats window on a DC path). */
  const decodeDiag = ref<RcDecodeDiag | null>(null)

  let pc: RTCPeerConnection | null = null
  /** Data channels we open proactively (per docs §5). Labels match the
   *  agent's expected routing: input/control/clipboard/files. */
  const channels: Record<string, RTCDataChannel> = {}
  // #2638 - a display-match request made before the control channel opened,
  // sent from its `onopen` (see `sendDisplayMatch`).
  const heldDisplayMatch = new HeldRequest<{ width: number; height: number } | null>()
  const inputChannelOpen = ref(false)
  // Multi-user P3: the session's EFFECTIVE input grant, from
  // `rc:session.created.permissions`. `true` until a server says otherwise
  // (pre-P3 servers omit the field = as-requested). Reset on each connect.
  const inputGranted = ref(true)
  // The same, for CLIPBOARD: `false` = the channel was dropped
  // (`dropClipboardChannel`) and the view hides its clipboard controls.
  const clipboardGranted = ref(true)
  // FR-85 P3c — RECORD survives the hub only when this controller may record
  // AND the device's owner opted in. `recordRefused` is the server's reason
  // when it did not (`controller_not_allowed`, `device_not_opted_in`), so the
  // toolbar can explain instead of only hiding. Reset on each connect.
  const recordGranted = ref(false)
  const recordRefused = ref<string | null>(null)
  const recording = useRemoteRecording()
  // FR-99 P1c — PRIVACY survives the hub only on a device that serves privacy
  // mode (its owner allowed it), and never under break-glass. `privacyRefused`
  // is the server's reason when it did not. Asked for only when the device
  // serves it (`withPrivacyAsked`). Reset on each connect.
  const privacyGranted = ref(false)
  const privacyRefused = ref<string | null>(null)
  const privacy = usePrivacyMode()
  // FR-101 P2c — the features the session policy took out of this session
  // (`rc:session.created.features_refused`: clipboard, files, audio → the
  // reason), so each control can say why instead of failing on a click, and
  // clipboard auto-sync stands down. Reset on each connect.
  const featuresRefused = ref<Record<string, string>>({})
  // Only an explicit effective FILES grant on the signed-in connection can
  // participate in a manager copy. Bind both endpoints to their own session.
  const filesGranted = ref(false)
  let copySubject: {
    userId: string | null
    view: ReturnType<typeof currentPlatformView>
    shareId: string | null
  } | null = null
  // Polling replaces the device and account records. Depend on their IDs so
  // an unchanged subject keeps the same session object across those refreshes.
  const copyAgentId = computed(() => agent?.value?.id)
  const copyUserId = computed(() => opts?.userId?.())
  const fileCopySession = computed(() => {
    if (phase.value !== 'connected' || !sessionId.value || !filesGranted.value ||
      featuresRefused.value.files || externalMode || silentMonitor || !copySubject?.userId ||
      !lastConnectArgs || copyAgentId.value !== lastConnectArgs.agentId ||
      copySubject.userId !== copyUserId.value || copySubject.view !== currentPlatformView() ||
      (sharedMode && (!copySubject.shareId || copySubject.shareId !== opts?.shareGrantId?.()))) return null
    return {
      userId: copySubject.userId, view: copySubject.view, sessionId: sessionId.value,
      agentId: lastConnectArgs.agentId, tenantId: lastConnectArgs.orgId, shareId: copySubject.shareId,
    }
  })

  // Pending clipboard:read requests. Keyed by `req_id` so interleaved
  // reads can resolve independently. The agent echoes the req_id back
  // on `clipboard:content` / `clipboard:error`; a 5 s timeout rejects
  // stale requests so the UI toast doesn't spin forever.
  const pendingClipboardReads = new Map<
    number,
    { resolve: (text: string) => void; reject: (err: Error) => void; timer: ReturnType<typeof setTimeout> }
  >()
  let nextClipboardReqId = 1

  // ---- Clipboard v2: auto-sync engine ----------------------------------
  // Bidirectional clipboard sync without the manual toolbar buttons.
  // Local → remote: focus/visibility/poll/paste triggers read the local
  // clipboard and push changes over the DC. Remote → local: the agent
  // pushes clipboard:event / img streams after clipboard:subscribe.
  // The echo gate (+ the agent's SelfMarks) breaks the infinite loop
  // both directions independently.
  const clipboardAutoSyncEnabled = ref(readStoredClipboardAutoSync())
  /** Latched true when clipboard-read permission is DENIED (not on
   *  transient focus races — see handleClipboardReadDenied). The view
   *  shows a one-shot snackbar + Settings hint; manual buttons keep
   *  working via their own gesture-anchored reads. */
  const clipboardSyncBlocked = ref(false)
  const clipboardEchoGate = createClipboardEchoGate()

  /** Write-acks: id → shared promise + settle. Multiple hash aliases (e.g.
   *  rich HTML + plain text for the same clipboard transfer id) share ONE
   *  entry so one immediate ACK settles every alias in 0 ms instead of
   *  overwriting an earlier waiter and stalling it until timeout. */
  const pendingClipboardAcks = new Map<
    string,
    { promise: Promise<void>; onSettle: () => void; timer: ReturnType<typeof setTimeout> }
  >()
  function awaitClipboardAck(id: string, timeoutMs: number): Promise<void> {
    const existing = pendingClipboardAcks.get(id)
    if (existing) return existing.promise
    let onSettle!: () => void
    let timer!: ReturnType<typeof setTimeout>
    const promise = new Promise<void>((resolve) => {
      timer = setTimeout(() => {
        pendingClipboardAcks.delete(id)
        resolve()
      }, timeoutMs)
      onSettle = () => {
        clearTimeout(timer)
        pendingClipboardAcks.delete(id)
        resolve()
      }
    })
    pendingClipboardAcks.set(id, { promise, onSettle, timer })
    return promise
  }
  function settleClipboardAck(id: unknown) {
    if (typeof id !== 'string') return
    pendingClipboardAcks.get(id)?.onSettle()
  }

  /** Un-acked local-to-remote writes, keyed by content hash. The echo gate
   *  remembers a hash at SEND time, so a deferred Ctrl+V that short-circuits
   *  on `knows(hash)` could flush while the agent's OS write (ordered DC +
   *  worker-thread hop) was still in flight — the remote app then pasted the
   *  STALE clipboard. That is the exact race the ack gate was built for,
   *  re-opened through the gate's own memory (auto-sync ON made it MORE
   *  likely). Short-circuit lanes must await the outstanding write first. */
  const unackedClipboardWrites = new Map<string, Promise<void>>()
  function trackClipboardWrite(hash: string, id: string) {
    if (!supportsClipboardAck.value) return
    const p = awaitClipboardAck(id, CLIPBOARD_ACK_TIMEOUT_MS).then(() => {
      if (unackedClipboardWrites.get(hash) === p) unackedClipboardWrites.delete(hash)
    })
    unackedClipboardWrites.set(hash, p)
  }
  function awaitOutstandingClipboardWrite(hash: string): Promise<void> {
    return unackedClipboardWrites.get(hash) ?? Promise.resolve()
  }

  /** Rich reads (accept:["image","html"]) that may resolve as an
   *  image/html stream instead of clipboard:content. Keyed by the
   *  same req_id namespace as pendingClipboardReads. */
  const pendingClipboardRichReads = new Map<
    number,
    {
      resolve: (
        content:
          | { kind: 'image'; blob: Blob; w: number; h: number }
          | { kind: 'html'; html: string; text: string }
          | { kind: 'native'; rtf: Uint8Array<ArrayBuffer>; html: string; text: string },
      ) => void
      reject: (err: Error) => void
    }
  >()

  type RemoteClipContent =
    | { kind: 'text'; text: string }
    | { kind: 'image'; blob: Blob; w: number; h: number }
    | { kind: 'html'; html: string; text: string }
    | { kind: 'native'; rtf: Uint8Array<ArrayBuffer>; html: string; text: string }
  /** Latest remote change that arrived while this tab was unfocused
   *  (clipboard writes need document focus). Applied on refocus unless
   *  the operator copied something new locally in the meantime —
   *  local wins then (last-writer-wins approximation, no clocks). */
  let pendingRemoteApply: RemoteClipContent | null = null

  /** v2.2 — the full fidelity path is available only when the REMOTE
   *  agent speaks native AND THIS machine has a local bridge to reach
   *  its own RTF clipboard. */
  const canUseNativeClipboard = computed(
    () => supportsClipboardNative.value && localClipboardBridge.value === true,
  )

  /** Probe the local agent's clipboard bridge once (loopback, ~1.5 s
   *  timeout). A local enrolled agent with the clipboard feature
   *  answers; anything else (no agent, feature off, PNA-blocked)
   *  leaves the flag false and the viewer stays on the DC lanes. */
  async function probeLocalClipboardBridge(): Promise<void> {
    if (!supportsClipboardNative.value) {
      localClipboardBridge.value = false
      localClipboardBridgePort.value = null
      return
    }
    // Walk the candidate range: a host with several agents binds
    // distinct ports, and only the WINDOWS-native one carries the
    // `x-meshharbor-clipboard-native` header (Access-Control-Expose-
    // Headers'd for cross-origin reads). Gating on it means a WSL /
    // Linux agent answering earlier in the range is skipped and the
    // Windows agent found on the next port. First match wins.
    for (const port of LOCAL_RELAY_PROBE_PORTS) {
      const ctrl = new AbortController()
      const timer = setTimeout(() => ctrl.abort(), 1200)
      try {
        const res = await fetch(clipboardBridgeUrl(port), { method: 'GET', signal: ctrl.signal })
        const reachable = res.ok || res.status === 204
        if (reachable && res.headers.get('x-meshharbor-clipboard-native') === '1') {
          localClipboardBridge.value = true
          localClipboardBridgePort.value = port
          return
        }
        // Reachable but not native (a non-Windows agent) → keep walking.
      } catch {
        // Nothing on this port (connection refused = fast) → next.
      } finally {
        clearTimeout(timer)
      }
    }
    localClipboardBridge.value = false
    localClipboardBridgePort.value = null
  }

  /** Read the local machine's native clipboard (RTF + alternates) via
   *  the bridge. Null when the bridge is absent or holds no RTF. */
  async function readLocalNativeClipboard(): Promise<
    { rtf: Uint8Array<ArrayBuffer>; html: string; text: string } | null
  > {
    const port = localClipboardBridgePort.value
    if (localClipboardBridge.value !== true || port == null) return null
    const ctrl = new AbortController()
    const timer = setTimeout(() => ctrl.abort(), 5000)
    try {
      const res = await fetch(clipboardBridgeUrl(port), { method: 'GET', signal: ctrl.signal })
      if (res.status === 204 || !res.ok) return null
      return parseNativeClipPayload(await res.json())
    } catch {
      return null
    } finally {
      clearTimeout(timer)
    }
  }

  /** Write RTF + alternates to the local machine's clipboard via the
   *  bridge. Returns true on success. */
  async function writeLocalNativeClipboard(content: {
    rtf: Uint8Array<ArrayBuffer>
    html: string
    text: string
  }): Promise<boolean> {
    const port = localClipboardBridgePort.value
    if (localClipboardBridge.value !== true || port == null) return false
    const ctrl = new AbortController()
    const timer = setTimeout(() => ctrl.abort(), 8000)
    try {
      const res = await fetch(clipboardBridgeUrl(port), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          rtf: bytesToBase64(content.rtf),
          html: content.html,
          text: content.text,
        }),
        signal: ctrl.signal,
      })
      return res.ok || res.status === 204
    } catch {
      return false
    } finally {
      clearTimeout(timer)
    }
  }

  async function writeRemoteContentToLocalClipboard(content: RemoteClipContent): Promise<void> {
    try {
      if (content.kind === 'native') {
        // v2.2 — full fidelity: write RTF (embedded images) to the
        // local clipboard via the bridge. Fall back to the html lane
        // if the bridge write fails.
        const ok = await writeLocalNativeClipboard(content)
        if (ok) {
          clipboardEchoGate.recordApplied(hashClipboardBytes(content.rtf))
          if (content.text) clipboardEchoGate.recordPushed(hashClipboardText(content.text))
          return
        }
        if (content.html) {
          await writeRemoteContentToLocalClipboard({
            kind: 'html',
            html: content.html,
            text: content.text,
          })
        } else if (content.text) {
          await writeRemoteContentToLocalClipboard({ kind: 'text', text: content.text })
        }
        return
      }
      if (content.kind === 'text') {
        await globalThis.navigator.clipboard.writeText(content.text)
        clipboardEchoGate.recordApplied(hashClipboardText(content.text))
      } else if (content.kind === 'html') {
        // v2.1 — both formats in one ClipboardItem: rich-aware local
        // paste targets take the html, plain editors the text alt.
        await globalThis.navigator.clipboard.write([
          new ClipboardItem({
            'text/html': new Blob([content.html], { type: 'text/html' }),
            'text/plain': new Blob([content.text], { type: 'text/plain' }),
          }),
        ])
        // Read back — Chrome re-serializes CF_HTML on write; hash what
        // a later local read will actually see so the echo gate holds.
        try {
          const items = await globalThis.navigator.clipboard.read()
          for (const item of items) {
            if (item.types.includes('text/html')) {
              const backHtml = await (await item.getType('text/html')).text()
              const backText = item.types.includes('text/plain')
                ? await (await item.getType('text/plain')).text()
                : ''
              clipboardEchoGate.recordApplied(hashClipboardHtml(backHtml, backText))
              // The text alt may surface alone via readText-based
              // polling — record it too so it isn't re-pushed.
              if (backText) clipboardEchoGate.recordPushed(hashClipboardText(backText))
              break
            }
          }
        } catch {
          clipboardEchoGate.recordApplied(hashClipboardHtml(content.html, content.text))
        }
      } else {
        await globalThis.navigator.clipboard.write([
          new ClipboardItem({ 'image/png': content.blob }),
        ])
        // Chrome re-encodes PNGs on write — read back and hash what a
        // later local read will actually see, else the echo gate
        // false-negatives and we push the image straight back.
        try {
          const items = await globalThis.navigator.clipboard.read()
          for (const item of items) {
            if (item.types.includes('image/png')) {
              const back = await item.getType('image/png')
              clipboardEchoGate.recordApplied(
                hashClipboardBytes(new Uint8Array(await back.arrayBuffer())),
              )
              break
            }
          }
        } catch {
          /* best-effort — the agent-side seq/self-marks still hold */
        }
      }
    } catch (e) {
      // Focus lost between check and write, or permission denied —
      // drop; the next remote change re-pushes.
      console.debug('[rc] clipboard apply failed', e)
    }
  }

  function applyRemoteClipboard(content: RemoteClipContent) {
    if (!clipboardAutoSyncEnabled.value) return
    // FR-101 P2c — the session policy took the clipboard out of this session.
    if (featuresRefused.value.clipboard) return
    if (!globalThis.document.hasFocus()) {
      pendingRemoteApply = content // latest wins
      return
    }
    void writeRemoteContentToLocalClipboard(content)
  }

  function handleClipboardReadDenied(e: unknown) {
    // NotAllowedError also fires on focus races ("Document is not
    // focused" — DevTools focus, window switch mid-await). Only latch
    // the blocked state when the permission is truly denied.
    void (async () => {
      try {
        const status = await globalThis.navigator.permissions.query({
          name: 'clipboard-read' as PermissionName,
        })
        if (status.state === 'denied') clipboardSyncBlocked.value = true
      } catch {
        /* permissions API unavailable — stay optimistic, retry later */
      }
    })()
    console.debug('[rc] clipboard read blocked', e)
  }

  async function pngDimensions(blob: Blob): Promise<{ w: number; h: number } | null> {
    try {
      const bmp = await createImageBitmap(blob)
      const d = { w: bmp.width, h: bmp.height }
      bmp.close()
      return d
    } catch {
      return null
    }
  }

  /** v2.1 — stream pre-built rich frames (html or image) with SCTP
   *  backpressure. Returns false when the DC dies mid-stream. */
  async function sendRichFramesOverDc(
    ch: RTCDataChannel,
    built: { begin: string; frames: Uint8Array<ArrayBuffer>[]; end: string },
  ): Promise<boolean> {
    try {
      ch.send(built.begin)
      for (const frame of built.frames) {
        while (ch.bufferedAmount > 4 * 1024 * 1024) {
          await new Promise((r) => setTimeout(r, 20))
          if (ch.readyState !== 'open') return false
        }
        ch.send(frame)
      }
      ch.send(built.end)
      return true
    } catch {
      return false
    }
  }

  /** v2.2 — read the local machine's native RTF via the bridge and
   *  push it as a native transfer (full fidelity, embedded images).
   *  Returns true when HANDLED (pushed or recognized as an echo);
   *  false → the caller falls back to the html/text lanes. `textHash`
   *  is the readText hash that triggered the sync — recorded so later
   *  polls don't re-push the text alt. */
  async function pushLocalNativeToRemote(ch: RTCDataChannel, textHash: string): Promise<boolean> {
    const native = await readLocalNativeClipboard()
    if (!native) return false // no RTF locally → html/text fallback
    const rtfHash = hashClipboardBytes(native.rtf)
    if (!clipboardEchoGate.shouldPush(rtfHash)) {
      clipboardEchoGate.recordPushed(textHash)
      return true
    }
    const built = buildClipboardNativeFrames(native.rtf, native.html, native.text)
    if (!built) return false // oversized → html/text fallback
    if (!(await sendRichFramesOverDc(ch, built))) return false
    clipboardEchoGate.recordPushed(rtfHash)
    clipboardEchoGate.recordPushed(textHash)
    trackClipboardWrite(rtfHash, built.id)
    trackClipboardWrite(textHash, built.id)
    if (native.html) {
      const htmlHash = hashClipboardHtml(native.html, native.text)
      clipboardEchoGate.recordPushed(htmlHash)
      trackClipboardWrite(htmlHash, built.id)
    }
    return true
  }

  /** v2.1 — read the local clipboard's text/html (one clipboard.read())
   *  and push it as an html transfer. Returns true when the change was
   *  HANDLED (pushed, or recognized as an echo) — the caller then skips
   *  the plain-text fallback. `textHash` is the readText-derived hash
   *  that triggered the sync; recorded alongside the combined hash so
   *  later readText polls don't re-push the text alt. */
  async function pushLocalHtmlToRemote(ch: RTCDataChannel, textHash: string): Promise<boolean> {
    let items: ClipboardItems
    try {
      items = await globalThis.navigator.clipboard.read()
    } catch (e) {
      if (e instanceof DOMException && e.name === 'NotAllowedError') {
        handleClipboardReadDenied(e)
      }
      return false
    }
    for (const item of items) {
      if (!item.types.includes('text/html')) continue
      let html = ''
      let text = ''
      try {
        html = await (await item.getType('text/html')).text()
        if (item.types.includes('text/plain')) {
          text = await (await item.getType('text/plain')).text()
        }
      } catch {
        return false
      }
      if (!html) return false
      const combinedHash = hashClipboardHtml(html, text)
      if (!clipboardEchoGate.shouldPush(combinedHash)) {
        // Known rich content (we applied or pushed it) resurfacing via
        // a fresh readText hash — remember the alt so the caller and
        // future polls stay quiet.
        clipboardEchoGate.recordPushed(textHash)
        return true
      }
      const built = buildClipboardHtmlFrames(html, text)
      if (!built) return false // oversized html → plain-text fallback
      if (!(await sendRichFramesOverDc(ch, built))) return false
      clipboardEchoGate.recordPushed(combinedHash)
      clipboardEchoGate.recordPushed(textHash)
      trackClipboardWrite(combinedHash, built.id)
      trackClipboardWrite(textHash, built.id)
      return true
    }
    return false // no html on the clipboard → plain-text fallback
  }

  async function pushLocalImageToRemote(ch: RTCDataChannel): Promise<boolean> {
    let items: ClipboardItems
    try {
      items = await globalThis.navigator.clipboard.read()
    } catch (e) {
      // DataError = clipboard holds no readable data (e.g. files) —
      // a transient skip, NOT a permission problem.
      if (e instanceof DOMException && e.name === 'NotAllowedError') {
        handleClipboardReadDenied(e)
      }
      return false
    }
    for (const item of items) {
      if (!item.types.includes('image/png')) continue
      let blob: Blob
      try {
        blob = await item.getType('image/png')
      } catch {
        return false
      }
      if (blob.size === 0 || blob.size > CLIPBOARD_IMAGE_MAX_BYTES) return false
      const png = new Uint8Array(await blob.arrayBuffer())
      const hash = hashClipboardBytes(png)
      if (!clipboardEchoGate.shouldPush(hash)) return false
      const dims = await pngDimensions(blob)
      if (!dims) return false
      try {
        const { begin, frames, end } = buildClipboardImageFrames(png, dims.w, dims.h)
        ch.send(begin)
        for (const frame of frames) {
          while (ch.bufferedAmount > 4 * 1024 * 1024) {
            await new Promise((r) => setTimeout(r, 20))
            if (ch.readyState !== 'open') return false
          }
          ch.send(frame)
        }
        ch.send(end)
        clipboardEchoGate.recordPushed(hash)
        return true
      } catch {
        return false
      }
    }
    return false
  }

  let clipboardPushInFlight = false
  let clipboardSyncDirty = false
  let lastClipboardSyncAttempt = 0
  // Cache the last raw clipboard text + hash so the 2 s auto-sync poll skips
  // re-normalizing and re-hashing unchanged large clipboards with BigInt FNV.
  let lastReadClipboardRaw: string | null = null
  let lastReadClipboardHash: string | null = null
  async function syncLocalClipboardToRemote(
    reason: 'focus' | 'visible' | 'poll' | 'paste-intent' | 'connect',
  ): Promise<void> {
    if (!clipboardAutoSyncEnabled.value || clipboardSyncBlocked.value) return
    if (phase.value !== 'connected') return
    // FR-101 P2c — the agent would refuse every push: the session policy took
    // the clipboard out of this session.
    if (featuresRefused.value.clipboard) return
    const ch = channels.clipboard
    if (!ch || ch.readyState !== 'open') return
    if (!globalThis.document.hasFocus()) return
    if (clipboardPushInFlight) {
      // focus + visibilitychange fire back-to-back on refocus; the second
      // trigger used to be silently dropped while the first was still
      // reading — mark dirty and re-run once the in-flight pass ends.
      clipboardSyncDirty = true
      return
    }
    const now = Date.now()
    if (now - lastClipboardSyncAttempt < CLIPBOARD_SYNC_MIN_INTERVAL_MS) return
    lastClipboardSyncAttempt = now
    clipboardPushInFlight = true
    try {
      // Focus-conflict rule: refocusing with a stashed remote change —
      // local wins ONLY if the operator copied something new while
      // away (its hash is unknown to the gate); else the stash applies.
      const stashed = pendingRemoteApply
      pendingRemoteApply = null
      let text = ''
      try {
        text = await globalThis.navigator.clipboard.readText()
      } catch (e) {
        handleClipboardReadDenied(e)
        return
      }
      let hash: string | null
      if (text === lastReadClipboardRaw) {
        hash = lastReadClipboardHash
      } else {
        lastReadClipboardRaw = text
        hash = normalizeClipboardText(text) !== '' ? hashClipboardText(text) : null
        lastReadClipboardHash = hash
      }
      if (hash !== null) {
        if (clipboardEchoGate.shouldPush(hash)) {
          // v2.2 — richest available: when both ends can do native and
          // this machine has a local bridge, ship RTF (embedded
          // images). One bridge GET per actual change, not per tick.
          if (canUseNativeClipboard.value && reason !== 'poll') {
            const handled = await pushLocalNativeToRemote(ch, hash)
            if (handled) return
          }
          // v2.1 — new content detected via the cheap readText. Prefer
          // the RICH form when the agent takes html: one clipboard.read()
          // per actual change (not per poll tick).
          if (supportsClipboardHtml.value) {
            const handled = await pushLocalHtmlToRemote(ch, hash)
            if (handled) return
          }
          try {
            // RAW text on the wire — see sendClipboardWriteOverDc.
            const { id } = sendClipboardWriteOverDc(ch, text)
            clipboardEchoGate.recordPushed(hash)
            trackClipboardWrite(hash, id)
          } catch {
            /* DC hiccup — the next trigger retries */
          }
          return
        }
      } else if (supportsClipboardImages.value && reason !== 'poll') {
        // Image push is event-driven only: polling clipboard.read()
        // every 2 s would fetch + hash up to 8 MiB per tick.
        const pushed = await pushLocalImageToRemote(ch)
        if (pushed) return
      }
      if (stashed) await writeRemoteContentToLocalClipboard(stashed)
    } finally {
      clipboardPushInFlight = false
      if (clipboardSyncDirty) {
        clipboardSyncDirty = false
        // Re-run after the throttle window — the dropped trigger may have
        // seen NEWER clipboard content than the pass that just finished.
        setTimeout(() => {
          void syncLocalClipboardToRemote(reason)
        }, CLIPBOARD_SYNC_MIN_INTERVAL_MS)
      }
    }
  }

  function sendClipboardSubscription(on: boolean) {
    const ch = channels.clipboard
    if (!ch || ch.readyState !== 'open' || !supportsClipboardEvents.value) return
    try {
      ch.send(
        JSON.stringify(
          on
            ? {
                t: 'clipboard:subscribe',
                events: [
                  'text',
                  ...(supportsClipboardImages.value ? ['image'] : []),
                  ...(supportsClipboardHtml.value ? ['html'] : []),
                  // Only ask for native events if we can actually apply
                  // them (local bridge present) — else the remote would
                  // ship megabytes of RTF we'd only downgrade to html.
                  ...(canUseNativeClipboard.value ? ['native'] : []),
                ],
              }
            : { t: 'clipboard:unsubscribe' },
        ),
      )
    } catch {
      /* DC closing */
    }
  }

  /** `clipboardSyncBlocked` used to be a PERMANENT latch — one transient
   *  'denied' (focus race, temporary policy) killed auto-sync for the rest
   *  of the page's life. Re-probe the permission on window focus and
   *  un-latch when it reports granted; no prompt is shown by query(). */
  async function maybeUnblockClipboardSync(): Promise<void> {
    if (!clipboardSyncBlocked.value) return
    try {
      const status = await globalThis.navigator.permissions.query({
        name: 'clipboard-read' as PermissionName,
      })
      if (status.state === 'granted') clipboardSyncBlocked.value = false
    } catch {
      /* Permissions API unavailable — stay blocked */
    }
  }

  function startClipboardPollTimer() {
    if (clipboardSyncPollTimer || !clipboardSyncTriggersOn) return
    if (globalThis.document?.hidden || globalThis.document?.visibilityState === 'hidden') return
    clipboardSyncPollTimer = setInterval(() => {
      if (
        !globalThis.document?.hidden &&
        globalThis.document?.visibilityState !== 'hidden' &&
        globalThis.document.hasFocus()
      ) {
        void syncLocalClipboardToRemote('poll')
      }
    }, CLIPBOARD_SYNC_POLL_MS)
  }
  function stopClipboardPollTimer() {
    if (clipboardSyncPollTimer) {
      clearInterval(clipboardSyncPollTimer)
      clipboardSyncPollTimer = null
    }
  }
  function onWindowFocusClipboard() {
    void maybeUnblockClipboardSync().then(() => syncLocalClipboardToRemote('focus'))
  }
  function onVisibilityClipboard() {
    if (globalThis.document.visibilityState === 'visible') {
      startClipboardPollTimer()
      void syncLocalClipboardToRemote('visible')
    } else {
      stopClipboardPollTimer()
    }
  }
  let clipboardSyncPollTimer: ReturnType<typeof setInterval> | null = null
  let clipboardSyncTriggersOn = false
  function startClipboardSyncTriggers() {
    if (clipboardSyncTriggersOn) return
    clipboardSyncTriggersOn = true
    globalThis.window.addEventListener('focus', onWindowFocusClipboard)
    globalThis.document.addEventListener('visibilitychange', onVisibilityClipboard)
    startClipboardPollTimer()
  }
  function stopClipboardSyncTriggers() {
    if (!clipboardSyncTriggersOn) return
    clipboardSyncTriggersOn = false
    globalThis.window.removeEventListener('focus', onWindowFocusClipboard)
    globalThis.document.removeEventListener('visibilitychange', onVisibilityClipboard)
    stopClipboardPollTimer()
    lastReadClipboardRaw = null
    lastReadClipboardHash = null
  }

  function setClipboardAutoSyncEnabled(on: boolean) {
    clipboardAutoSyncEnabled.value = on
  }
  watch(clipboardAutoSyncEnabled, (on) => {
    persistClipboardAutoSync(on)
    if (on) {
      sendClipboardSubscription(true)
      if (channels.clipboard?.readyState === 'open') {
        startClipboardSyncTriggers()
        void syncLocalClipboardToRemote('focus')
      }
    } else {
      sendClipboardSubscription(false)
      stopClipboardSyncTriggers()
      pendingRemoteApply = null
    }
  })

  // ---- File-DC registry (shared across all `files` channel transfers) ----
  // The `files` DC carries multiple concurrent kinds of work in 0.3.0+:
  // single-file uploads, multi-file upload queues (Phase 1), single-file
  // downloads (Phase 2), folder downloads (Phase 4), and dir-list requests
  // (Phase 3). All of them are demuxed from a single persistent
  // `onmessage` listener attached at DC creation time (see channels.files
  // setup further down). Per-call listener-add was the pattern in 0.2.x;
  // it works for one transfer at a time but doesn't compose with
  // concurrent up + down or a queued multi-upload.
  //
  // Each entry tracks a state (`pending` → `settled`); only the first
  // transition wins, so a `files:cancel` racing a `files:complete` /
  // `files:eof` doesn't double-resolve the Promise.
  type UploadResolve = (result: { path: string; bytes: number }) => void
  type DownloadResolve = (result: { name: string; bytes: number }) => void
  // FileSystemWritableFileStream is the showSaveFilePicker writable
  // (Chrome / Edge / Safari 17+). Older TS lib targets miss the type;
  // we keep the structural shape we actually use to avoid a lib bump.
  type SaveWritable = {
    write: (data: Uint8Array | ArrayBuffer) => Promise<void>
    close: () => Promise<void>
    abort: (reason?: unknown) => Promise<void>
    seek?: (position: number) => Promise<void>
    truncate?: (size: number) => Promise<void>
  }
  type DownloadEntry = {
    kind: 'download'
    status: 'pending' | 'pending-resume' | 'finalizing' | 'settled'
    resolve: DownloadResolve
    reject: (err: Error) => void
    // Sink: either a streaming writable (Chrome) OR a Blob accumulator
    // (Firefox / Safari < 17). Decided at downloadFile() time and
    // populated when files:offer arrives.
    saveMode: 'stream' | 'blob' | 'pending'
    copySize?: number
    writable: SaveWritable | null
    blobs: BlobPart[]
    name: string
    suggestedName?: string
    bytesReceived: number
    expectedSize: number | null
    mime?: string
    isFolder?: boolean
    etag?: string
    requestedOffset?: number
    requestedLength?: number
    skipFinalize?: boolean
    hasPendingBlob?: boolean
    pendingWriteBytes?: number
    segmentStartOffset: number
    segmentBytes: number
    segmentHasher: StreamingSha256
    writeChain: Promise<void>
    writeError: Error | null
    /** Transfers-panel row id (stays stable across re-ids). */
    transferRowId: string
    channel?: RTCDataChannel
    onDcClosed?: () => void
    onEtagMismatch?: (message: string) => void
  }
  /**
   * Upload entry. rc.19 carries enough context to re-pump after a
   * DC drop:
   * - `bytesAcked` mirrors the agent's last `files:progress` so
   *   `files:resume` knows the safest offset to request.
   * - `file` / `relPath` / `destPath` survive the original
   *   closure-only state from rc.18's `uploadOne` so the resume
   *   loop can call `innerPump` again without rebuilding the
   *   call-site context.
   * - `status: 'pending-resume'` is the in-between state set by
   *   the DC-close handler when the agent has the resume cap;
   *   the wrapper transitions it back to `'pending'` after
   *   `files:resumed` lands.
   */
  type UploadEntry = {
    kind: 'upload'
    status: 'pending' | 'pending-resume' | 'settled'
    resolve: UploadResolve
    reject: (err: Error) => void
    bytesAcked: number
    file: File
    relPath?: string
    destPath?: string
    expectedSha256?: string
    onAccepted?: (path: string) => void
    copyDestination?: string
    /** Transfers-panel row id (stays stable if fresh-begin rebinds wire id). */
    transferRowId: string
    channel?: RTCDataChannel
    onDcClosed?: () => void
  }
  type RegistryEntry = UploadEntry | DownloadEntry
  const filesRegistry = new Map<string, RegistryEntry>()
  /** Monotonic generation incremented on explicit disconnect() or fresh non-reconnect
   *  connect(). Binds resumable upload/download retry loops to their originating
   *  session so a cancelled/disconnected transfer can NEVER resume onto another agent. */
  let disconnectGeneration = 0

  function parseStrictSha256Hex(raw: unknown): { valid: boolean; value: string | null } {
    // Only `undefined` (field omitted by an older 0.5.0 agent) counts as absent;
    // explicit JSON `null`, empty strings, or non-64-hex values fail closed.
    if (raw === undefined) return { valid: true, value: null }
    if (typeof raw === 'string' && /^[0-9a-f]{64}$/i.test(raw)) {
      return { valid: true, value: raw.toLowerCase() }
    }
    return { valid: false, value: null }
  }

  function settleAllFileTransfersOnDisconnect(reason: string): void {
    activeDownloadId = null
    for (const [id, w] of Array.from(pendingResumePromises.entries())) {
      clearTimeout(w.timer)
      pendingResumePromises.delete(id)
      w.reject(new Error(reason))
    }
    for (const id of Array.from(filesRegistry.keys())) {
      const entry = filesRegistry.get(id)
      if (!entry || entry.status === 'settled' || entry.status === 'finalizing') continue
      const settled = settleEntry(id)
      if (!settled) continue
      const rowId = settled.transferRowId || id
      patchTransfer(rowId, { status: 'error', error: reason })
      if (settled.kind === 'download' && settled.writable) {
        void settled.writeChain
          .catch(() => {})
          .then(() => settled.writable?.abort(reason).catch(() => {}))
      }
      settled.onDcClosed?.()
      settled.reject(new Error(reason))
    }
  }

  type ResumeReply = {
    acceptedOffset: number
    prefixSha256?: string
  }
  type ResumeWaiter = {
    channel?: RTCDataChannel
    resolve: (reply: ResumeReply) => void
    reject: (err: Error) => void
    timer: ReturnType<typeof setTimeout>
  }
  const pendingResumePromises = new Map<string, ResumeWaiter>()
  // The browser-side demux contract: while a download `files:offer` is
  // active, every binary frame on the DC belongs to that id. There can
  // only be one active outgoing transfer at a time (server enforces);
  // we mirror that here so binary chunks find the right writable.
  let activeDownloadId: string | null = null
  // Settle an entry exactly once. Returns true if THIS call won the
  // transition; false if the entry was already settled. The caller uses
  // the return value to skip duplicate resolve / reject.
  function settleEntry(id: string): RegistryEntry | null {
    const entry = filesRegistry.get(id)
    if (!entry || entry.status === 'settled') return null
    entry.status = 'settled'
    filesRegistry.delete(id)
    return entry
  }

  // Reactive list of in-flight + recently-finished file transfers. The
  // Transfers chip in RemoteControl.vue binds to this. Entries auto-prune
  // after 10 s in a terminal state so the panel doesn't grow unboundedly
  // over a long session.
  type TransferStatus =
    | 'queued'
    | 'running'
    /** rc.19: DC closed mid-upload but the agent has the resume cap;
     *  the wrapper is waiting for the WebRTC peer to reconnect so
     *  it can issue `files:resume`. Operator sees "Reconnecting N/6". */
    | 'reconnecting'
    | 'complete'
    | 'error'
    | 'cancelled'
  interface Transfer {
    id: string
    kind: 'upload' | 'download'
    name: string
    bytes: number
    total: number | null
    status: TransferStatus
    error?: string
  }
  const transfers = ref<Transfer[]>([])
  function pushTransfer(t: Transfer) {
    transfers.value = [...transfers.value, t]
  }
  function patchTransfer(id: string, patch: Partial<Transfer>) {
    transfers.value = transfers.value.map((t) => (t.id === id ? { ...t, ...patch } : t))
    if (patch.status === 'complete' || patch.status === 'error' || patch.status === 'cancelled') {
      // Auto-prune after 10 s in a terminal state. rc.19 'reconnecting'
      // is explicitly NOT terminal — the wrapper transitions out of it
      // either back to 'running' (resume accepted) or to 'error' (6
      // attempts exhausted), at which point this branch fires again.
      setTimeout(() => {
        transfers.value = transfers.value.filter((t) => t.id !== id)
      }, 10_000)
    }
  }

  // Stats polling: interval handle + last snapshot so each poll can
  // derive a delta bitrate. Reset in teardown() so a fresh connection
  // doesn't see a stale byte counter.
  let statsTimer: ReturnType<typeof setInterval> | null = null
  // rc.188 — viewer-rate feedback. The decode worker reports a CUMULATIVE
  // backlog-drop counter; we diff it per window to derive the per-window
  // `struggling` bit sent to the agent (see `sendDecodeStat`). Reset in
  // teardown so a fresh connection doesn't see a stale total.
  let lastBacklogDrops = 0
  // P6 — flow-control knobs + the sustained-window struggle fold. One bad
  // window no longer trips the agent's fps clamp (which costs ~20 s of lazy
  // recovery); the run must persist `struggleWindows` consecutive windows.
  const flowParams = storedFlowParams()
  const struggleWindow = new StruggleWindow(flowParams.struggleWindows)
  let statsPrevBytes = 0
  let statsPrevTsMs = 0
  /** rcfix 2026-11-04 — selected-pair payload bytes (`transportBytesReceived`). */
  let statsTransportBytes = 0
  let lastQualitySentAtMs = 0
  let lastQualitySentPrev: SessionQualityPrev | null = null
  let latestQualitySample: SessionQualitySample | null = null

  function sendSessionQuality(opts: { escaped: boolean; escapeReason?: string }) {
    try {
      const sid = sessionId.value
      if (!sid || ws.status !== 'connected') return
      const sample = latestQualitySample
      if (!opts.escaped) {
        if (phase.value !== 'connected') return
        if (!sample || sample.candidate_type !== 'relay') return
        if (sample.delta_packets < RC_SESSION_QUALITY_MIN_PACKETS) return
        const now = Date.now()
        if (lastQualitySentAtMs > 0 && now - lastQualitySentAtMs < RC_SESSION_QUALITY_INTERVAL_MS) {
          return
        }
        lastQualitySentAtMs = now
        lastQualitySentPrev = sample.nextPrev
      }
      const payload: Record<string, unknown> = {
        t: 'rc:session.quality',
        session_id: sid,
        rx_loss_permille: sample?.rx_loss_permille ?? 0,
        freeze_count: sample?.freeze_count ?? 0,
        escaped: opts.escaped,
      }
      if (sample?.rtt_ms !== undefined) payload.rtt_ms = sample.rtt_ms
      if (sample?.candidate_type !== undefined) payload.candidate_type = sample.candidate_type
      if (opts.escaped && opts.escapeReason) payload.escape_reason = opts.escapeReason
      ws.sendRaw(payload)
    } catch {
      /* best-effort telemetry: never disturb an active session */
    }
  }

  // FR-1 P7 — agent clock sync for the HUD's end-to-end frame age. A probe
  // rides every stats tick (`rc:clock` on the control DC, ~60 B); the agent
  // echoes t0 + its process-epoch µs, we keep the lowest-RTT sample of the
  // last CLOCK_RING (both clocks are fixed-origin, so the offset is a
  // constant — min-RTT is purely about asymmetry error), and push the offset
  // to whichever decode worker is painting. Old agents never echo: the ring
  // stays empty and the HUD simply shows no age.
  const CLOCK_RING = 8
  let clockSamples: ClockSample[] = []
  let clockBest: ClockSample | null = null

  function sendClockProbe() {
    const ch = channels.control
    if (!ch || ch.readyState !== 'open') return
    try {
      ch.send(JSON.stringify({ t: 'rc:clock', t0: epochNowUs() }))
    } catch {
      /* channel closed between check and send — next tick retries */
    }
  }

  /** Post the current best offset to the active decode worker(s). Called
   *  on every new best sample AND from each worker's start path (the
   *  worker may be created after the offset is already known). */
  function pushClockOffset() {
    const msg = { type: 'clock-offset', offsetUs: clockBest?.offsetUs ?? null }
    try { hevcWorker?.postMessage(msg) } catch { /* worker torn down */ }
    try { vp9_444Worker?.postMessage(msg) } catch { /* worker torn down */ }
  }

  function handleClockEcho(t0: number, agentUs: number) {
    lastControlOrCursorInboundMs = performance.now()
    const s = clockSample(t0, epochNowUs(), agentUs)
    if (!s) return
    clockSamples.push(s)
    if (clockSamples.length > CLOCK_RING) clockSamples.shift()
    const best = bestClockSample(clockSamples)
    const changed = best !== null
      && (clockBest === null || best.offsetUs !== clockBest.offsetUs)
    clockBest = best
    if (changed) pushClockOffset()
  }

  function resetClockSync() {
    clockSamples = []
    clockBest = null
  }

  // Coalesce rapid mouse moves to one per animation frame (~60 Hz). Keys
  // and clicks are NOT coalesced — they're too meaningful to drop.
  let pendingMove: { x: number; y: number; mon: number } | null = null
  // FR-1 P6 — pointer cadence decoupled from rAF. The old
  // requestAnimationFrame coalescer tied mouse_move sends to the viewer's
  // compositor: a busy tab (heavy decode/FSR) slows rAF exactly when the
  // user is dragging, thinning the input stream the remote end needs most —
  // and even idle, rAF adds up to a frame (~16 ms) before the FIRST send.
  // Now: send immediately when the min-gap has passed, else one timer for
  // the remainder; latest-wins. 8 ms ≈ 125 Hz ceiling, ~60 B/msg — noise
  // even on a constrained relay. FR-98 C3: the gap is a knob for the field
  // A/B (`meshharbor-rc-input-gap`, `storedInputGapMs`); 8 unless set.
  const INPUT_MOVE_GAP_MS = storedInputGapMs()
  let moveTimer: ReturnType<typeof setTimeout> | null = null
  let lastMoveSentAt = 0

  function flushPendingMove() {
    moveTimer = null
    if (!pendingMove || !channels.input || channels.input.readyState !== 'open') return
    lastMoveSentAt = performance.now()
    sendInput({ t: 'mouse_move', ...pendingMove })
    pendingMove = null
  }

  /** Send now if the gap has passed, else arm one timer for the rest. */
  function schedulePendingMove() {
    if (moveTimer !== null) return
    const since = performance.now() - lastMoveSentAt
    if (since >= INPUT_MOVE_GAP_MS) {
      flushPendingMove()
    } else {
      moveTimer = setTimeout(flushPendingMove, INPUT_MOVE_GAP_MS - since)
    }
  }

  // FR-109 — relative mode. While the input surface holds Pointer Lock the
  // pointer belongs to the host app: moves are deltas, summed over the same
  // gap and sent as `mouse_rel` in whole counts (the accumulator keeps the
  // fraction). The view sets `relativeMouseAllowed` from the agent's caps
  // (`mouse-rel`), so an agent that cannot parse the frame never gets one.
  const relativeMouse = ref(false)
  const relativeMouseAllowed = ref(false)
  // FR-109 P3 — the auto-switch. The agent says `cursor:hide` when the host
  // hides its cursor (an app captured the pointer); the next click inside the
  // picture then enters relative mode, and the cursor coming back
  // (`cursor:pos`) leaves it, but only a lock the switch itself took.
  const relativeMouseAuto = ref(false)
  /** FR-111 P4b-2 — while a viewer dialog takes typing (the layout editor's
   *  names and labels), the keyboard does not reach the host: the window's
   *  key listener leaves every event to the page. Setting it lets go of
   *  what the keyboard holds on the host. */
  const keyboardPaused = ref(false)
  const hostCursorHidden = ref(false)
  /** Wave 2 — host advertised `cursor:clip` confinement (`confined: true`). */
  const hostCursorClipped = ref(false)
  /** This cursor channel has carried the host's pointer (`cursor:pos` or
   *  `cursor:shape`). A tracker that cannot see the pointer (Linux without DRM
   *  capture, macOS) sends one `cursor:hide` at the start and nothing more, so
   *  until then a hide does not switch. */
  let hostCursorTracked = false
  /** The person left an auto-entered lock while the cursor stayed hidden:
   *  no re-entry until it shows again. */
  let relativeAutoSuppressed = false
  /** `meshharbor-rc-relative-auto=off`, read when the input surface attaches. */
  let relativeAutoOff = false
  /** The click that entered relative mode is the gesture, not input: its
   *  button-up is swallowed too. */
  let swallowedButton: string | null = null
  const relAcc = createRelAccumulator()
  let relTimer: ReturnType<typeof setTimeout> | null = null
  let lastRelSentAt = 0
  /** The surface `attachInput` wired, which is what Pointer Lock locks. */
  let relativeSurface: HTMLElement | null = null

  // FR-111 P2 — how a finger drives the host: `direct` (the finger is the
  // pointer) or `trackpad` (it moves the pointer, which stays between
  // touches). Remembered per browser; `direct` until decision 1 says otherwise.
  // FR-111 decision 1 — with nothing remembered, a phone-sized screen starts in
  // trackpad mode.
  const touchMode = ref<TouchMode>(readTouchMode((() => {
    try {
      return globalThis.localStorage
    } catch {
      return null
    }
  })(), phoneSized(globalThis.screen)))
  function setTouchMode(m: TouchMode) {
    touchMode.value = m
    try {
      globalThis.localStorage.setItem(TOUCH_MODE_STORAGE_KEY, m)
    } catch {
      /* blocked site data: this tab only */
    }
  }

  // FR-111 P3 — the on-screen controls press through the attached stage,
  // which owns the held-input tracking and both pointer paths. The proxy is
  // stable for the overlay to hold; it drops presses while no stage is
  // attached.
  let controlsSink: ControlsSink | null = null
  const touchControlsSink: ControlsSink = {
    key: (code, down) => controlsSink?.key(code, down),
    button: (btn, down) => controlsSink?.button(btn, down),
    move: (dx, dy) => controlsSink?.move(dx, dy),
    begin: () => controlsSink?.begin(),
    end: () => controlsSink?.end(),
    width: () => controlsSink?.width() ?? 0,
  }

  function flushRel() {
    if (relTimer !== null) {
      clearTimeout(relTimer)
      relTimer = null
    }
    const d = relAcc.take()
    if (!d) return
    lastRelSentAt = performance.now()
    sendInput({ t: 'mouse_rel', dx: d.dx, dy: d.dy })
  }

  function scheduleRel() {
    if (relTimer !== null) return
    const since = performance.now() - lastRelSentAt
    if (since >= INPUT_MOVE_GAP_MS) {
      flushRel()
    } else {
      relTimer = setTimeout(flushRel, INPUT_MOVE_GAP_MS - since)
    }
  }

  /** FR-109 — enter relative mode: Pointer Lock on the input surface, asking
   *  for raw, unaccelerated deltas. Must run inside a user gesture (the
   *  toolbar control is one). A browser that rejects `unadjustedMovement`
   *  gets plain Pointer Lock. Resolves whether the lock was requested. */
  async function enterRelativeMouse(): Promise<boolean> {
    const el = relativeSurface
    if (!el || !relativeMouseAllowed.value || !inputGranted.value) return false
    if (globalThis.document?.pointerLockElement === el) return true
    type Lockable = { requestPointerLock(options?: { unadjustedMovement?: boolean }): Promise<void> | void }
    const lockable = el as unknown as Lockable
    try {
      await lockable.requestPointerLock({ unadjustedMovement: true })
    } catch {
      try {
        await lockable.requestPointerLock()
      } catch {
        return false
      }
    }
    return true
  }

  /** FR-109 P3 — the host's cursor is visible again (`cursor:pos` after a
   *  `cursor:hide`): an auto-entered lock goes, and the next hide may switch
   *  again. A lock the person took from the toolbar stays theirs.
   *  While `hostCursorClipped` holds (`cursor:clip { confined: true }`),
   *  host cursor warps (`cursor:pos`) must NOT exit auto-entered relative mode. */
  function onHostCursorShown() {
    if (hostCursorClipped.value) return
    if (!hostCursorHidden.value) return
    hostCursorHidden.value = false
    relativeAutoSuppressed = false
    if (relativeMouse.value && relativeMouseAuto.value) exitRelativeMouse()
  }

  /** FR-109 — leave relative mode (Esc does it too, as the browser's rule). */
  function exitRelativeMouse() {
    const doc = globalThis.document
    if (doc && relativeSurface && doc.pointerLockElement === relativeSurface) doc.exitPointerLock()
  }

  /** FR-109 — the view's gate, from `AgentCaps.input` and its kill switch.
   *  Withdrawn mid-lock (an older agent after a reconnect), the lock goes. */
  function setRelativeMouseAllowed(allowed: boolean) {
    relativeMouseAllowed.value = allowed
    if (!allowed) exitRelativeMouse()
  }

  function isReleaseInputMsg(msg: Record<string, unknown>): boolean {
    const t = msg.t
    if (t === 'mouse_release') return true
    if ((t === 'key' || t === 'mouse_button') && msg.down === false) return true
    return false
  }

  function enqueuePendingReliableInput(wireMsg: Record<string, unknown>): void {
    if (pendingReliableInput.length >= PENDING_RELIABLE_INPUT_MAX) {
      // Drop the oldest non-release event first so a burst never strands a key/button down.
      const dropIdx = pendingReliableInput.findIndex((m) => !isReleaseInputMsg(m))
      pendingReliableInput.splice(dropIdx >= 0 ? dropIdx : 0, 1)
    }
    pendingReliableInput.push(wireMsg)
  }

  function flushPendingReliableInput(ch: RTCDataChannel): void {
    if (pendingReliableInput.length === 0 || ch.readyState !== 'open') return
    const queued = pendingReliableInput.splice(0)
    for (const wireMsg of queued) {
      if (ch.readyState !== 'open') break
      try {
        ch.send(JSON.stringify(wireMsg))
      } catch {
        break
      }
    }
  }

  function hidIsOwned(code: number): boolean {
    const owners = hidOwners.get(code)
    return owners !== undefined && owners.size > 0
  }

  function acquireHidOwner(
    code: number,
    owner: string,
    mods: number,
    suppressDupDown: boolean,
  ): RTCDataChannel | null {
    if (!inputGranted.value) return null
    if (adminTakenOver.value) return null
    if (silentMonitor && !adminTakeoverActive.value) return null
    let owners = hidOwners.get(code)
    const alreadyOwned = owners !== undefined && owners.size > 0
    if (alreadyOwned && suppressDupDown) {
      const reliable = channels.inputReliable
      const ch =
        reliable && (reliable.readyState === 'open' || reliable.readyState === 'connecting')
          ? reliable
          : channels.input && channels.input.readyState === 'open'
            ? channels.input
            : null
      if (!ch) return null
      owners!.add(owner)
      return ch
    }
    const usedCh = sendInput({ t: 'key', code, down: true, mods })
    if (usedCh) {
      if (!owners) {
        owners = new Set()
        hidOwners.set(code, owners)
      }
      owners.add(owner)
    }
    return usedCh
  }

  function releaseHidOwner(
    code: number,
    owner: string,
    mods: number,
    emitIfUnowned: boolean,
  ): boolean {
    const owners = hidOwners.get(code)
    const hadOwner = owners?.delete(owner) ?? false
    if (owners && owners.size > 0) {
      // Another source still holds this HID — suppress premature OS KeyUp.
      return false
    }
    if (owners) hidOwners.delete(code)
    if (!hadOwner && !emitIfUnowned) return false
    sendInput({ t: 'key', code, down: false, mods })
    return true
  }

  function sendInput(msg: Record<string, unknown>): RTCDataChannel | null {
    // Multi-user P3: a view-effective session (the server stripped INPUT
    // because another live session holds it) sends nothing - the agent's
    // input DC is in drop-only mode anyway; suppressing here saves the
    // wire and makes the state observable (`inputGranted` export).
    if (!inputGranted.value) return null
    // 0.5.0 — Admin takeover / silent monitor view-only client-side guard:
    // regular controllers stop sending wire input while an admin holds control,
    // and silent monitors stay strictly view-only until takeover is toggled on.
    if (adminTakenOver.value) return null
    if (silentMonitor && !adminTakeoverActive.value) return null
    // Route stateful transitions (key edges, text, mouse button edges,
    // relative press/release, SAS) over the reliable ordered `input-reliable`
    // DC when negotiated so packet loss or reordering cannot leave a key or
    // mouse button stuck down; keep coalesced motion/wheel on the unreliable
    // unordered `input` lane for lowest jitter.
    const t = msg.t
    const stateful =
      t === 'key' ||
      t === 'key_text' ||
      t === 'mouse_button' ||
      t === 'mouse_press' ||
      t === 'mouse_release' ||
      t === 'sas'
    const reliable = stateful ? channels.inputReliable : undefined
    if (reliable && reliable.readyState === 'connecting') {
      // While the negotiated reliable DC is still opening, queue stateful
      // events in exact FIFO order instead of spilling them onto unordered
      // `input` (which lets a later release on `input-reliable` overtake a
      // press on `input`). Flush immediately in `inputReliable.onopen`.
      if (idleEndsAt.value !== null) idleEndsAt.value = null
      lastUserInputSentAtMs = performance.now()
      inputSeq = ((inputSeq + 1) >>> 0) || 1
      const wireMsg = msg.seq === undefined ? { ...msg, seq: inputSeq } : msg
      enqueuePendingReliableInput(wireMsg)
      return reliable
    }
    // Fall back to `channels.input` only when `inputReliable` is absent/not
    // negotiated or has closed/errored.
    const ch = reliable && reliable.readyState === 'open' ? reliable : channels.input
    if (!ch || ch.readyState !== 'open') return null
    // FR-101 P4b-2b — this input is activity: the device withdraws its idle
    // warning on its next look, and the countdown goes now, not seconds later.
    if (idleEndsAt.value !== null) idleEndsAt.value = null
    lastUserInputSentAtMs = performance.now()
    // Attach a wrapping monotonic non-zero u32 `seq` so host `frame-telemetry`
    // `lastInputSeq` can measure end-to-end input-to-photon RTT.
    inputSeq = ((inputSeq + 1) >>> 0) || 1
    const wireMsg = msg.seq === undefined ? { ...msg, seq: inputSeq } : msg
    try {
      ch.send(JSON.stringify(wireMsg))
      return ch
    } catch {
      /* channel may have closed between the check and send — drop */
      return null
    }
  }

  /** FR-16 L4 — send one bench probe on the input channel. Same gates as
   *  `sendInput` (an INPUT-less session sends nothing), but it reports
   *  whether the probe left, so only a probe that did is timed. */
  function sendBenchProbe(probe: { t: 'probe'; seq: number }): boolean {
    if (!inputGranted.value) return false
    const ch = channels.input
    if (!ch || ch.readyState !== 'open') return false
    try {
      ch.send(JSON.stringify(probe))
      return true
    } catch {
      return false
    }
  }

  /** FR-16 L4, target mode — the probe is a real pointer move onto cell
   *  `seq` of the host's `meshharbord probe-target` window. Aimed with the
   *  agent's reported native size, since the window lives in the host's own
   *  pixels however the stream is scaled. Same gates as `sendInput`. */
  function sendBenchTargetMove(probe: { t: 'probe'; seq: number }): boolean {
    if (!inputGranted.value) return false
    const ch = channels.input
    if (!ch || ch.readyState !== 'open') return false
    const video = benchSurface?.querySelector('video') as HTMLVideoElement | null
    const monW = videoInfo.value?.native_w || mediaIntrinsicW.value || video?.videoWidth || 0
    const monH = videoInfo.value?.native_h || mediaIntrinsicH.value || video?.videoHeight || 0
    const p = probeTargetPointer(monW, monH, probe.seq)
    if (!p) return false
    try {
      ch.send(JSON.stringify({ t: 'mouse_move', x: p.x, y: p.y, mon: 0 }))
      return true
    } catch {
      return false
    }
  }

  /** FR-16 L4 — a sampler read probe `seq` off a frame painted at
   *  `paintedAt` (epoch ms). */
  function onBenchProbe(seq: unknown, paintedAt: unknown, path: BenchPath) {
    if (typeof seq !== 'number' || typeof paintedAt !== 'number') return
    benchProber?.onPainted(seq, paintedAt, path)
  }

  /** FR-16 L4 — start probing: called when the input channel opens, and a
   *  no-op unless this session resolved `sessionBench`. Every sampler is
   *  armed per probe; only the one painting frames can answer. */
  function startBench() {
    if (!sessionBench || benchProber) return
    videoBench = createVideoBenchSampler({
      findVideo: () => (benchSurface?.querySelector('video') as HTMLVideoElement | null) ?? null,
      onProbe: (seq, paintedAt) => onBenchProbe(seq, paintedAt, 'video'),
    })
    const target = sessionBenchMode === 'target'
    benchProber = createBenchProber({
      send: target ? sendBenchTargetMove : sendBenchProbe,
      maxSeq: target ? PROBE_TARGET.cells : undefined,
      arm: (seq) => {
        hevcWorker?.postMessage({ type: 'bench-arm', seq })
        vp9_444Worker?.postMessage({ type: 'bench-arm', seq })
        webcodecsWorker?.postMessage({ type: 'bench-arm', seq })
        videoBench?.arm(seq)
      },
      flush: (batch) => {
        console.info('[rc] bench', formatBenchLine(benchStats(batch.rtts, batch.lost), batch.paths))
        l4Uploader.send(batch, {
          tenantId: expectedOrgTid(null, location.pathname) ?? lastConnectArgs?.orgId ?? null,
          agentOrgId: lastConnectArgs?.orgId ?? null,
          agentId: lastConnectArgs?.agentId ?? null,
          sessionId: sessionId.value,
        })
      },
    })
    benchProber.start()
  }

  function stopBench() {
    benchProber?.stop()
    benchProber = null
    videoBench?.stop()
    videoBench = null
  }

  /** Type literal text on the remote host. Used by the on-screen
   *  mobile keyboard and the IME composition path: the agent's
   *  `enigo.text()` invokes the OS Unicode-typing API, so emoji /
   *  CJK / accented Latin all round-trip without any HID-code
   *  mapping on the browser side. Safe to call when the input
   *  channel isn't open — silent drop. */
  function sendKeyText(text: string) {
    if (!text) return
    sendInput({ t: 'key_text', text })
  }

  /** Target-side input eligibility: iOS targets (ReplayKit broadcast) and
   *  agents reporting `has_input_permission === false` are strictly view-only
   *  regardless of legacy/absent server permission bits. */
  function targetAllowsInput(): boolean {
    const a = agent?.value
    if (!a) return true
    if (a.os === 'ios') return false
    if (a.capabilities && a.capabilities.has_input_permission === false) return false
    return true
  }

  /** Send a HID key event. Used by the mobile keyboard's special-
   *  key toolbar (Esc/Tab/Enter/Backspace/arrows + modifier keys).
   *  Mirrors the wire shape of the regular physical-key path. Pass
   *  the same `code` / `down` / `mods` triple as `decideKeyAction`
   *  produces. Safe to call when the input channel isn't open.
   *
   *  `mods` bitfield: 0x01 = Ctrl, 0x02 = Shift, 0x04 = Alt,
   *  0x08 = Meta/Win — matches `kbdCodeToHid` callers throughout
   *  the codebase. */
  function sendKey(code: number, down: boolean, mods: number = 0) {
    if (down) {
      acquireHidOwner(code, 'virtual', mods, isModifierHid(code))
    } else {
      releaseHidOwner(code, 'virtual', mods, true)
    }
  }

  /** Send an Android system navigation action (Back / Home / Recents) as a
   *  well-defined HID Usage Page 0x07 press+release pair over the input DC. */
  function sendAndroidNav(action: AndroidNavAction) {
    const mapping = ANDROID_NAV_KEYS[action]
    sendKey(mapping.code, true, mapping.mods)
    sendKey(mapping.code, false, mapping.mods)
  }

  /**
   * rc.23 — request a tail of the agent's log file over the control
   * DC. Sends `rc:logs-fetch { lines }` and awaits the matching
   * `rc:logs-fetch.reply`. Single-flight: a second call while one is
   * pending cancels the prior promise (the late reply is dropped).
   *
   * Returns the reply or rejects with a clear error when the control
   * DC isn't open / the timeout fires / agent is too old to support
   * the message. Newer agents reply within ~50 ms for the default
   * 500-line tail; the 8 s timeout is generous for slow disks.
   */
  // rc.23 hotfix #4 — default tail reduced 500 → 200 lines. The
  // reply JSON for 500 lines could reach ~50–60 KB, very close to
  // webrtc-rs's SCTP `max_message_size` default of 65536. 200 lines
  // ≈ 25 KB, safe margin. Operator can still ask for up to 5000 via
  // the UI line-count selector — the agent clamps anyway.
  function fetchAgentLogs(lines = 200): Promise<RcLogsFetchReply> {
    return new Promise((resolve, reject) => {
      const ch = channels.control
      if (!ch || ch.readyState !== 'open') {
        reject(new Error('control DC not open — not connected to agent'))
        return
      }
      // Cancel any prior in-flight request — late reply is dropped.
      const prevResolver = pendingLogsResolver
      if (prevResolver !== null) {
        // Resolve the prior promise with a synthetic error so its
        // caller doesn't hang forever.
        prevResolver({ ok: false, error: 'superseded by a newer fetch' })
      }
      agentLogsLoading.value = true
      // `isActive` is the single source of truth for "this request is
      // still awaiting a reply." Avoids the rc.23-first-cut bug where
      // the timer compared `pendingLogsResolver === resolve` but the
      // pendingLogsResolver had been reassigned to a wrapper closure,
      // so the timer body's guard always failed and the spinner spun
      // forever when the agent didn't respond (old agent unaware of
      // `rc:logs-fetch`, or DC half-open after a peer drop).
      let isActive = true
      // rc.23 hotfix #2 — 30 s timeout (was 8 s). the field-test host field
      // report: log fetch timing out even on rc.23 agent. Agent's
      // file read might be ESET-intercepted (the agent's tracing
      // log is itself a file that ESET scans on read). 8 s gave too
      // little budget; 30 s matches the "operator clicks Refresh
      // and waits a beat" experience.
      const timer = setTimeout(() => {
        if (!isActive) return
        isActive = false
        pendingLogsResolver = null
        agentLogsLoading.value = false
        reject(
          new Error(
            'rc:logs-fetch timed out after 30 s — agent might be on rc.22 or older, or its log read is being held by the AV scanner'
          )
        )
      }, 30000)
      pendingLogsResolver = (reply) => {
        if (!isActive) return
        isActive = false
        clearTimeout(timer)
        pendingLogsResolver = null
        agentLogsLoading.value = false
        resolve(reply)
      }
      try {
        const payload = JSON.stringify({ t: 'rc:logs-fetch', lines })
        // rc.23 hotfix #4 — outbound trace so DevTools shows the
        // request actually went out. Paired with the inbound trace
        // on `channels.control.onmessage`, the field can verify
        // request-vs-reply round-trip status without an agent log.
        // eslint-disable-next-line no-console
        console.log('[rc:control] outbound:', payload)
        ch.send(payload)
      } catch (e) {
        if (!isActive) return
        isActive = false
        clearTimeout(timer)
        pendingLogsResolver = null
        agentLogsLoading.value = false
        reject(e instanceof Error ? e : new Error(String(e)))
      }
    })
  }

  // ── Remote app selection & launch (virtual-desktop hosts) ──────────
  // All three ride the control DC (same request/reply shape as
  // rc:logs-fetch), id-correlated via `pendingAppsRequests`. The 10 s
  // timeout doubles as the old-agent detector: an agent that predates
  // rc:apps.* never replies → `appsSupported` flips false → menu disables.
  function sendAppsRequest<T extends RcAppsListReply | RcAppsActionReply>(
    msg: Record<string, unknown> | null,
    onTimeout?: () => void,
  ): Promise<T> {
    const ch = channels.control
    if (!ch || ch.readyState !== 'open') {
      return Promise.reject(new Error('control DC not open — not connected to agent'))
    }
    if (!msg || typeof msg.id !== 'string') {
      return Promise.reject(new Error('malformed apps request'))
    }
    const id = msg.id
    return new Promise<T>((resolve, reject) => {
      const timer = setTimeout(() => {
        if (pendingAppsRequests.delete(id)) {
          onTimeout?.()
          if (appsSupported.value === null) appsSupported.value = false
          reject(new Error('apps request timed out (10 s) — agent may predate rc:apps.*'))
        }
      }, 10_000)
      pendingAppsRequests.set(id, {
        resolve: resolve as (r: RcAppsListReply | RcAppsActionReply) => void,
        reject,
        timer,
      })
      try {
        ch.send(JSON.stringify(msg))
      } catch (e) {
        clearTimeout(timer)
        pendingAppsRequests.delete(id)
        reject(e instanceof Error ? e : new Error(String(e)))
      }
    })
  }

  /** Fetch the remote desktop's window list + launchable apps. Populates
   *  `remoteWindows` / `launchableApps` / `appsSupported` via the
   *  control-DC onmessage arm; also resolves with the reply. */
  function refreshApps(): Promise<RcAppsListReply> {
    appsLoading.value = true
    return sendAppsRequest<RcAppsListReply>(appsListWireMessage(makeAppsReqId()), () => {
      appsLoading.value = false
    }).finally(() => {
      appsLoading.value = false
    })
  }
  /** Focus a window by its opaque id from the last list. For a detached
   *  tmux session (a `tmux:<name>` synthetic id) the agent re-attaches by
   *  spawning a fresh xterm. */
  function focusWindow(windowId: string): Promise<RcAppsActionReply> {
    return sendAppsRequest<RcAppsActionReply>(appsFocusWireMessage(makeAppsReqId(), windowId))
  }
  /** Launch a new allowlisted app by its key. */
  function launchApp(appKey: string): Promise<RcAppsActionReply> {
    return sendAppsRequest<RcAppsActionReply>(appsLaunchWireMessage(makeAppsReqId(), appKey))
  }

  /** Send a `rc:quality` preference over the control channel. Safe to
   *  call while the channel is closed — it's a no-op until open. Also
   *  sent automatically when the channel first opens so the agent
   *  learns the restored preference without user interaction. */
  /** P6 — ask the agent's InputArbiter for the exclusive-mode floor. The
   *  reply is the next `rc:control.state` broadcast (granted = we become
   *  the holder; an ACTIVE holder keeps it and state shows who). */
  function requestControl() {
    sendControl({ t: 'rc:control.request' })
  }

  /** FR-27 — the holder hands the floor to whoever is waiting, without making
   *  them wait out the idle timer. The agent validates both ends (only the
   *  current holder may grant, and only to the session that actually asked),
   *  so a stale click cannot hand control to whoever asked last. */
  function grantControl(session: string) {
    sendControl({ t: 'rc:control.grant', session })
  }

  /** FR-27 — the holder declines, or the requester withdraws. The agent
   *  accepts it from either, so one verb clears the chip on both toolbars. */
  function dismissControlRequest() {
    sendControl({ t: 'rc:control.dismiss' })
  }

  /** Fire-and-forget on the control DC. No-op while it is closed — every
   *  caller here is a UI affordance whose reply is the next
   *  `rc:control.state` broadcast, so a dropped send self-corrects. */
  function sendControl(msg: Record<string, unknown>) {
    const ch = channels.control
    if (!ch || ch.readyState !== 'open') return
    try {
      ch.send(JSON.stringify(msg))
    } catch {
      /* drop */
    }
  }

  /** FR-92 — ask the device to turn keep busy on (with these settings) or
   *  off. The device decides — its arbiter checks this session's INPUT
   *  grant, the floor and the org — and answers every viewer with
   *  `rc:keep-busy.state`; a refusal comes back to this viewer alone. */
  function setKeepBusy(req: KeepBusyRequest) {
    sendControl(keepBusySetMessage(req))
  }

  /** P6 — toggle the device's arbitration mode in-session (INPUT-granted
   *  sessions only; the arbiter enforces). */
  function setInputMode(mode: 'free' | 'exclusive') {
    const ch = channels.control
    if (!ch || ch.readyState !== 'open') return
    try {
      ch.send(JSON.stringify({ t: 'rc:control.mode', mode }))
    } catch {
      /* drop */
    }
  }

  function sendQualityPreference() {
    const ch = channels.control
    if (!ch || ch.readyState !== 'open') return
    try {
      ch.send(JSON.stringify({ t: 'rc:quality', quality: quality.value }))
    } catch {
      /* channel closed between check and send — drop */
    }
  }

  /** rc.130 — ask the agent to force an encoder keyframe (IDR). A decode
   *  worker fires this (its `request-keyframe` message) after it drops
   *  deltas to recover from a decode backlog and needs a fresh resync
   *  point. The agent min-gap-clamps it. No-op if the control channel
   *  isn't open. */
  function requestKeyframe() {
    // The worker fires this after dropping deltas on a decode backlog; the agent
    // forces a fresh IDR so the decoder can resync. The viewer's sustainable-rate
    // feedback (rc.188, `sendDecodeStat`) is what makes the agent slow down —
    // this stays purely as the resync trigger.
    const ch = channels.control
    if (!ch || ch.readyState !== 'open') return
    try {
      ch.send(JSON.stringify({ t: 'rc:keyframe' }))
    } catch {
      /* channel closed between check and send — drop */
    }
  }

  /** rc.188 — push the viewer's measured decode rate + a struggling bit to the
   *  agent over the control DC. Sent once per stats window from the active
   *  decode worker's `stats` message. No-op while the channel is closed. */
  function sendDecodeStat(
    fps: number,
    struggling: boolean,
    age?: { avgMs: number; minMs: number } | null,
    probeRttMs?: number | null,
    link?: { rxBps: number; queueMs: number | null } | null,
    arrival?: { avgMs: number } | null,
  ) {
    const ch = channels.control
    if (!ch || ch.readyState !== 'open') return
    try {
      ch.send(
        JSON.stringify(decodeStatWireMessage(fps, struggling, age, probeRttMs, link, arrival)),
      )
    } catch {
      /* channel closed between check and send — drop */
    }
  }

  /** rc.188 — fold one decode-worker `stats` message into the agent feedback.
   *  `framesDroppedBacklog` is a cumulative counter, so a positive delta since
   *  last window means the viewer dropped frames to a backlog THIS window; a
   *  decode queue > 1 means it's backing up even before it had to drop. Either
   *  is "struggling". */
  function handleDecoderStats(m: {
    fps?: number
    framesDroppedBacklog?: number
    decodeQueueSize?: number
    age?: HopWindow | null
    /** FR-70 M0 — the window's age at arrival (null until the probe locks). */
    arrival?: HopWindow | null
    /** FR-59 P3 — bytes/s the worker actually received this window. */
    bitrateBps?: number
    /** FR-59 P3 — ms the transit queue grew this window; `null`/absent =
     *  fewer than two frames arrived, which is no-signal, not stability. */
    queueMs?: number | null
  }) {
    const drops = typeof m.framesDroppedBacklog === 'number' ? m.framesDroppedBacklog : 0
    const delta = Math.max(0, drops - lastBacklogDrops)
    lastBacklogDrops = drops
    const queue = typeof m.decodeQueueSize === 'number' ? m.decodeQueueSize : 0
    // A window is "bad" when we dropped frames to a backlog, OR the queue is
    // deep enough that we're about to (the worker drops at queue > maxQueue).
    // P6 — the struggling bit needs a SUSTAINED run of bad windows (default
    // 2 consecutive; `meshharbor-rc-struggle-windows=1` restores the legacy
    // instantaneous rule). P1's field read showed a healthy viewer parks at
    // queue 0, so a single-window blip (a big IDR landing, a GPU hiccup) was
    // a false positive that cost ~20 s of lazily-recovered reduced fps.
    const bad = delta > 0 || queue > flowParams.struggleQueue
    // FR-15 — ride the window's paint age along. Present only once the
    // clock probe has locked and frames actually painted (n > 0); the
    // agent treats its absence as "no signal", not as a 0 ms age.
    const age = m.age && m.age.n > 0 ? { avgMs: m.age.avgMs, minMs: m.age.minMs } : null
    // FR-59 P3 — the link report. `bitrateBps` is the worker's own count of
    // bytes it RECEIVED this window (it already computed it for the stats
    // pill), and `queueMs` is how much the transit queue grew. Both come
    // from the worker's local clock, so unlike `age` they survive a link
    // whose congestion biases the clock probe.
    const link =
      typeof m.queueMs === 'number'
        ? { rxBps: typeof m.bitrateBps === 'number' ? m.bitrateBps : 0, queueMs: m.queueMs }
        : null
    // FR-70 M0 — the age at arrival, present under the same conditions as
    // `age` (probe locked, frames painted).
    const arrival = age && m.arrival && m.arrival.n > 0 ? { avgMs: m.arrival.avgMs } : null
    sendDecodeStat(
      typeof m.fps === 'number' ? m.fps : 0,
      struggleWindow.observe(bad),
      age,
      clockBest?.rttMs ?? null,
      link,
      arrival,
    )
  }

  /** Update the controller's quality preference, persist it, and push
   *  the new value to the agent. No-ops (other than the persist) if the
   *  control channel isn't open yet — the onopen handler will re-send. */
  function setQuality(q: RcQuality) {
    quality.value = q
    persistQuality(q)
    sendQualityPreference()
  }

  /** Force a specific codec for the next session. Pass `null` to clear
   *  the override. Takes effect on the next `connect()` — live sessions
   *  keep whatever SDP they negotiated at start. Persisted to
   *  localStorage so the preference survives a reload. */
  function setPreferredCodec(c: RcPreferredCodec | null) {
    preferredCodec.value = c
    persistPreferredCodec(c)
  }

  /** Update the stage render mode. Takes effect immediately — CSS
   *  bindings + input coordinate mapping both switch live. */
  function setScaleMode(m: RcScaleMode) {
    scaleMode.value = m
    persistScaleMode(m)
  }

  function setScrollAuto(on: boolean) {
    scrollAuto.value = on
    persistScrollAuto(on)
  }

  /** Update the custom-scale percent (clamped to [5, 1000]). Takes
   *  effect immediately even when `scaleMode !== 'custom'`; switching
   *  back to custom picks up the latest value. */
  function setScaleCustomPercent(n: number) {
    // One decimal: FR-74 P4 — exact 1:1 at 150 % display scaling is 66.7 %.
    const clamped = Math.round(Math.max(5, Math.min(1000, n)) * 10) / 10
    scaleCustomPercent.value = clamped
    persistScalePct(clamped)
  }

  /** Send the current resolution preference over the control DC.
   *  Safe to call while the channel is closed — no-op until open; the
   *  `channels.control.onopen` handler calls this automatically so a
   *  page reload re-emits the stored preference without user action. */
  /** 0.5.0 — Browser-side `rc:admin.takeover` over WebRTC DC is deliberately
   *  disabled; takeover is authorized exclusively by the server HTTP route
   *  `POST /api/tenant/:tid/monitoring/takeover` -> `ServerMsg::AdminTakeover`,
   *  and `adminTakeoverActive` updates upon agent `rc:control.state` ack. */
  function setAdminTakeover(_active: boolean): boolean {
    return false
  }

  function shouldSuppressFitForDisplayMatch(explicitDisplayMatch = false): boolean {
    if (resolution.value.mode !== 'fit') return false
    if (explicitDisplayMatch) return true
    return opts?.displayMatchEnabled?.() === true && !displayMatchState.value?.refused
  }

  function sendResolutionPreference() {
    if (silentMonitor) return
    const ch = channels.control
    if (!ch || ch.readyState !== 'open') return
    const msg = resolutionWireMessage(resolution.value)
    if (!msg) return
    try {
      ch.send(JSON.stringify(msg))
    } catch {
      /* channel closed between check and send — drop */
    }
  }

  /** rc.191 — send a display-match request over the control DC: the agent
   *  switches its display to the largest mode fitting `dims` (viewer stage
   *  in physical px) and restores on `null` / channel close. Held while
   *  the channel is not open yet, and sent from its `onopen` (#2638). */
  function sendDisplayMatch(dims: { width: number; height: number } | null) {
    if (silentMonitor) return
    const ch = channels.control
    if (!ch || ch.readyState !== 'open') {
      // #2638 - not open yet: `channels.control.onopen` sends it.
      heldDisplayMatch.hold(dims)
      return
    }
    heldDisplayMatch.clear()
    try {
      ch.send(JSON.stringify(displayMatchWireMessage(dims)))
    } catch {
      /* channel closed between check and send — drop */
    }
  }

  /** rc.227 — ask the agent to switch the HOST's active keyboard
   *  layout (the Settings picker). `hkl` must come from
   *  `remoteLayout.installed[].hkl`. No explicit ack: the agent's
   *  re-sampled `rc:layout` push updates `remoteLayout`, and a
   *  lost/refused switch visibly snaps the picker back. */
  function setRemoteLayout(hkl: string) {
    const ch = channels.control
    if (!ch || ch.readyState !== 'open') return
    const msg = layoutSetWireMessage(hkl)
    if (!msg) return
    try {
      ch.send(JSON.stringify(msg))
    } catch {
      /* channel closed between check and send — drop */
    }
  }

  /** Update the controller's remote-resolution preference and push to
   *  the agent. For `fit` + `custom`, `width`/`height` are required;
   *  for `original`, they're ignored. Persisted per-agent so the
   *  choice survives reloads without bleeding across machines. */
  function setResolution(next: RcResolutionSetting) {
    resolution.value = next
    if (
      next.mode === 'fit' &&
      typeof next.width === 'number' &&
      next.width > 0 &&
      typeof next.height === 'number' &&
      next.height > 0
    ) {
      latestFitDims = clampFitDimensions(next.width, next.height)
    }
    // rc.190 (A1) — remember that the user picked THIS session. Before
    // this flag, a dropdown pick made BEFORE Connect was (a) never
    // persisted (`resolutionAgentId` is null until connect()) and then
    // (b) CLOBBERED by connect()'s readStoredResolution restore — the
    // field-reported "initial resolution selection doesn't work, I must
    // connect at original THEN change it" bug.
    resolutionUserPickedThisSession = true
    if (resolutionAgentId) persistResolution(resolutionAgentId, next)
    sendResolutionPreference()
  }

  /** Update the live viewport dimensions for `fit` mode without marking
   *  the resolution as an explicit user pick in localStorage. If the user
   *  explicitly picked `fit` this session, update the stored dimensions;
   *  otherwise leave localStorage untouched so the default stays unpersisted. */
  function setFitDimensions(
    width: number,
    height: number,
    nativeWidth?: number | null,
    nativeHeight?: number | null,
    force = false,
  ) {
    const clamped = clampFitDimensions(width, height, nativeWidth, nativeHeight)
    latestFitDims = clamped
    if (resolution.value.mode !== 'fit') return
    if (
      !force &&
      resolution.value.width === clamped.width &&
      resolution.value.height === clamped.height
    ) {
      return
    }
    const next: RcResolutionSetting = {
      mode: 'fit',
      width: clamped.width,
      height: clamped.height,
    }
    resolution.value = next
    if (resolutionUserPickedThisSession && resolutionAgentId) {
      persistResolution(resolutionAgentId, next)
    }
    sendResolutionPreference()
  }

  /** FR-119 P1 — send the frame-rate pick over the control DC, to an agent that
   *  advertises `fps-high` only: an older one cannot parse `rc:fps`. No-op while
   *  the channel is closed; `channels.control.onopen` calls this, so a reload
   *  re-asks without a click. The answer comes back in `rc:video-info`. */
  function sendFrameRatePreference() {
    if (!agentOffersHighRefresh(agent?.value?.capabilities?.video)) return
    sendControl(fpsWireMessage(frameRate.value))
  }

  /** FR-119 P1 — the viewer picked a frame rate. */
  function setFrameRate(next: FrameRate) {
    frameRate.value = next
    persistFrameRate(next)
    sendFrameRatePreference()
  }

  /** FR-119 P1 — the agent's answer, from the latest `rc:video-info`; `null`
   *  from an agent without `fps-high`. */
  const frameRateAnswer = computed(() => frameRateAnswerOf(videoInfo.value))

  /** Switch render path. Only takes effect on the next `connect()` —
   *  switching mid-session would require tearing down the receiver
   *  transform and replacing the DOM element the video paints into,
   *  which is more disruption than "reconnect to apply". Persisted
   *  per-browser. If WebCodecs isn't supported on this browser and
   *  the caller asks for `webcodecs`, we clamp to `video` silently so
   *  a stored preference from a different browser doesn't brick the
   *  viewer. */
  function setRenderPath(p: RcRenderPath) {
    const next = p === 'webcodecs' && !webcodecsSupported.value ? 'video' : p
    renderPath.value = next
    persistRenderPath(next)
  }

  /** Switch video transport. Only takes effect on the next `connect()`
   *  — the choice is baked into the rc:session.request payload. If the
   *  caller asks for `data-channel-vp9-444` but `vp9_444Supported` is
   *  false (older browser, or the async probe hasn't resolved yet),
   *  we still persist the preference so the toggle reflects the user
   *  intent; the actual transport negotiation falls back to webrtc
   *  on the agent side when its caps don't include the field. */
  function setVideoTransport(t: RcVideoTransport) {
    videoTransport.value = t
    persistVideoTransport(t)
  }

  /** Toggle opt-in host-audio reception. Only takes effect on the next
   *  `connect()` — the choice is baked into the `recvonly` audio
   *  transceiver + the request's `audio_enabled` field, both fixed at
   *  offer time. Persisted per-browser. */
  function setAudioEnabled(on: boolean) {
    audioEnabled.value = on
    persistAudioEnabled(on)
  }

  /** Retry playback of the received host-audio stream after the browser
   *  blocked autoplay-with-sound. The view calls this from a user
   *  gesture (the "unmute" button click) so the browser's autoplay
   *  policy is satisfied. The actual `<audio>.play()` lives in the
   *  view; here we just clear the blocked flag so the view's watcher
   *  re-attempts. Idempotent + safe when no audio is active. */
  function resumeAudioPlayback() {
    audioAutoplayBlocked.value = false
  }

  /** rc.62 — switch VP9 chroma preference. Only takes effect on the
   *  next `connect()` — the choice is baked into the
   *  `rc:session.request.chroma_pref` field. Older agents that don't
   *  understand the field ignore it and fall back to their own
   *  `MESHHARBORD_VP9_CHROMA` default (= no-op). */
  function setVp9Chroma(c: Vp9ChromaPref) {
    vp9Chroma.value = c
    persistVp9Chroma(c)
  }

  /** Send the current `rc:priority` dial over the control DC. Safe to call
   *  while closed — no-op until open; the control `onopen` handler calls it so
   *  a reload re-emits the stored dial without user action. */
  function sendPriorityPreference() {
    const ch = channels.control
    if (!ch || ch.readyState !== 'open') return
    try {
      ch.send(JSON.stringify(priorityWireMessage(priority.value)))
    } catch {
      /* channel closed between check and send — drop */
    }
  }

  /** Update the Priority dial, persist it, and push it to the agent. Unlike
   *  the codec/transport picks, this takes effect LIVE — the agent re-resolves
   *  the relay resolution cap on the next encoded frame. */
  function setPriority(p: RcPriority) {
    priority.value = p
    persistPriority(p)
    sendPriorityPreference()
  }

  /** Toggle the loopback-TURN corp-relay opt-in (Phase 2). Takes effect on the
   *  next `connect()`. */
  function setLocalRelayEnabled(on: boolean) {
    localRelayEnabled.value = on
    persistLocalRelay(on)
  }

  /** The unified Codec picker as a computed over the four underlying refs.
   *  `get` derives the current choice; `set` applies the full tuple through
   *  the existing setters (so persistence + connect-time wiring are unchanged).
   *  Takes effect on the next `connect()`, like the transport/chroma refs it
   *  drives. Also records the pick per agent once `codecAgentId` is known
   *  ("auto" clears that agent's override). */
  const codecChoice = computed<RcCodecChoice>({
    get: () => settingsToCodecChoice(videoTransport.value, vp9Chroma.value),
    set: (choice) => {
      const s = codecChoiceToSettings(choice, { h264Rtp: storedH264Rtp() })
      setVideoTransport(s.videoTransport)
      setVp9Chroma(s.chroma)
      setPreferredCodec(s.preferredCodec)
      setRenderPath(s.renderPath)
      codecUserPickedThisSession = true
      if (codecAgentId) persistCodecChoice(codecAgentId, choice)
    },
  })

  /** Persist-free twin of the `codecChoice` setter, used ONLY by the
   *  connect-time per-agent restore: writes the four refs directly so a
   *  stored override for agent X never leaks into the four GLOBAL
   *  localStorage keys (which stay the cross-agent default). Mirrors
   *  `setRenderPath`'s webcodecs-support fallback. */
  function applyCodecChoiceSettings(choice: RcCodecChoice) {
    const s = codecChoiceToSettings(choice, { h264Rtp: storedH264Rtp() })
    videoTransport.value = s.videoTransport
    vp9Chroma.value = s.chroma
    preferredCodec.value = s.preferredCodec
    renderPath.value =
      s.renderPath === 'webcodecs' && !webcodecsSupported.value ? 'video' : s.renderPath
  }

  /** Install the receiver transform EAGERLY (at pc.ontrack time) so
   *  Chrome routes encoded frames to the worker from the very first
   *  RTP packet. The worker decodes into a null sink until a canvas
   *  arrives via `attachCanvasToWorker()`; once the canvas lands, it
   *  transfers control + the worker starts painting. Previously we
   *  waited for the canvas before installing the transform, which
   *  looked like a race — some Chrome builds seem to lock frames
   *  onto the default decoder when the transform is assigned after
   *  the track has already started producing. */
  function installWebCodecsTransform(receiver: RTCRtpReceiver): boolean {
    const g = globalThis as unknown as {
      RTCRtpScriptTransform?: new (worker: Worker, opts: unknown) => unknown
    }
    const TransformCtor = g.RTCRtpScriptTransform
    if (typeof TransformCtor !== 'function') return false
    // Chrome (≤ 131 at least) installs RTCRtpScriptTransform on an
    // HEVC receiver without complaint but bypasses it — frames go
    // straight to the default decoder and our TransformStream never
    // sees them. Observed 2026-04-24 on Intel UHD + real HEVC track:
    // `receiver.getStats()` showed framesReceived + framesDecoded
    // climbing normally while the worker's `first-encoded-frame`
    // message never fired. Until Chrome closes that gap, auto-fall-
    // back to the `<video>` path for HEVC so the user sees video
    // instead of a black canvas.
    const sdpCodec = codecFromSdp(pc?.currentRemoteDescription?.sdp)
    const receiverCodec = shortCodecFromReceiver(receiver)
    const codec = sdpCodec ?? receiverCodec
    if (codec === 'h265') {
      console.warn(
        '[rc] webcodecs path skipped — Chrome does not forward HEVC frames to RTCRtpScriptTransform. Falling back to <video>. Use the Codec toolbar to force H.264 for a guaranteed WebCodecs path.',
      )
      return false
    }
    // rc.43 — Chrome 148+ regression: RTCRtpScriptTransform attaches +
    // configure() reports success but encoded frames are never delivered
    // to the transformer's readable; the worker's 3 s watchdog catches it
    // and tears down, but Chrome also holds frames off the default path
    // so the <video> fallback renders blank for 1-2 min. Pre-empt the
    // broken activation so the <video> path stays unobstructed from the
    // start.
    if (isChromeWithBrokenScriptTransform()) {
      console.warn(
        '[rc] webcodecs path skipped — Chrome 148+ regressed RTCRtpScriptTransform frame delivery. Falling back to <video>. See useRemoteControl.ts::isChromeWithBrokenScriptTransform for details.',
      )
      return false
    }
    let worker: Worker
    try {
      worker = new Worker(
        new URL('../workers/rc-webcodecs-worker.ts', import.meta.url),
        { type: 'module' },
      )
    } catch (err) {
      console.warn('[rc] worker construction failed', err)
      return false
    }
    worker.onmessage = (ev) => {
      const msg = ev.data as Record<string, unknown>
      if (!msg || typeof msg.type !== 'string') return
      if (msg.type === 'bench-probe') {
        onBenchProbe(msg.seq, msg.paintedAt, 'webcodecs')
        return
      }
      // FR-130 — its answers to a hold's mark (`rc.resume`'s `gap_ms`).
      if (msg.type === PAINT_GAP_MARKED || msg.type === PAINT_GAP_CLOSED) {
        if (holdGapPath === 'webcodecs' && worker === webcodecsWorker) {
          if (msg.type === PAINT_GAP_MARKED) holdGap?.marked(msg.sinceMs)
          else holdGap?.closed(msg.gapMs)
        }
        return
      }
      if (msg.type === 'first-frame' && typeof msg.width === 'number' && typeof msg.height === 'number') {
        mediaIntrinsicW.value = msg.width
        mediaIntrinsicH.value = msg.height
        markConnect('first_frame')
        logConnectTiming('first-frame')
        console.info('[rc] webcodecs first frame', msg.width, 'x', msg.height)
      } else if (msg.type === 'transform-active') {
        console.info('[rc] webcodecs transform active', msg)
      } else if (msg.type === 'first-encoded-frame' || msg.type === 'early-encoded-frame') {
        console.info('[rc] webcodecs encoded frame', msg)
      } else if (msg.type === 'reader-heartbeat') {
        console.info('[rc] webcodecs heartbeat', msg)
      } else if (msg.type === 'watchdog') {
        // Chrome's RTCRtpScriptTransform silently drops frames for
        // some codec/version combos (HEVC ≤ Chrome 131, also H.264
        // in some 2026-04-26 builds). The default decoder still gets
        // the frames via our pipeThrough → writable, so the
        // <video> element would render fine — we just need to swap
        // the DOM. Tear down the worker; webcodecsActive flips to
        // false; the view's `isWebCodecsRender` computed reverts;
        // Vue mounts <video> and the existing srcObject watcher
        // wires the stream. No reconnect needed.
        console.warn('[rc] webcodecs watchdog fired — auto-fallback to <video>', msg)
        stopWebCodecsPath()
      } else if (
        msg.type === 'decoder-error'
        || msg.type === 'decoder-configure-error'
        || msg.type === 'decode-error'
        || msg.type === 'reader-error'
        || msg.type === 'pipe-error'
      ) {
        // rc.43 — pre-rc.43 we only logged. Decoder errors after a
        // successful configure() (Chrome 148 VP9 profile-1 path,
        // mid-session codec change) would leave the canvas blank with
        // no recovery. Tear down so the view re-mounts <video> and the
        // standard RTP path takes over.
        console.warn('[rc] webcodecs worker error — auto-fallback to <video>', msg)
        stopWebCodecsPath()
      }
    }
    console.info('[rc] webcodecs path activating; codec:', codec, '(sdp:', sdpCodec, ' receiver:', receiverCodec, ')')
    try {
      ;(receiver as unknown as { transform: unknown }).transform = new TransformCtor(
        worker,
        { codec },
      )
    } catch (err) {
      console.warn('[rc] setting receiver.transform failed', err)
      worker.terminate()
      return false
    }
    webcodecsWorker = worker
    webcodecsActive.value = true
    // If the canvas is already mounted, attach it now; otherwise
    // the watcher picks it up when it lands.
    if (webcodecsCanvasEl.value) {
      attachCanvasToWorker(webcodecsCanvasEl.value)
    }
    // Kick a getStats diagnostic to confirm whether RTP is actually
    // flowing to this receiver — if bytesReceived rises but the
    // worker never posts `first-encoded-frame`, Chrome is dropping
    // frames before the transform.
    scheduleInboundRtpDiagnostic(receiver)
    return true
  }

  /** Hand an OffscreenCanvas to the worker so it can start painting.
   *  Returns false on transfer failure. Called immediately from
   *  `installWebCodecsTransform` when the canvas is already there,
   *  or later from the `webcodecsCanvasEl` watcher. */
  function attachCanvasToWorker(canvasEl: HTMLCanvasElement): boolean {
    if (!webcodecsWorker) return false
    let offscreen: OffscreenCanvas
    try {
      offscreen = canvasEl.transferControlToOffscreen()
    } catch (err) {
      console.warn('[rc] transferControlToOffscreen failed', err)
      return false
    }
    try {
      webcodecsWorker.postMessage(
        { type: 'init-canvas', canvas: offscreen, bench: sessionBench },
        [offscreen],
      )
      console.info('[rc] webcodecs: canvas attached to worker')
      return true
    } catch (err) {
      console.warn('[rc] worker init-canvas post failed', err)
      return false
    }
  }

  function scheduleInboundRtpDiagnostic(receiver: RTCRtpReceiver) {
    let ticks = 0
    const interval = setInterval(async () => {
      ticks += 1
      if (ticks > 5 || !webcodecsActive.value) {
        clearInterval(interval)
        return
      }
      try {
        const stats = await receiver.getStats()
        stats.forEach((r: { type?: string; bytesReceived?: number; framesReceived?: number; framesDecoded?: number }) => {
          if (r.type === 'inbound-rtp') {
            console.info('[rc] webcodecs diag inbound-rtp', {
              tick: ticks,
              bytesReceived: r.bytesReceived,
              framesReceived: r.framesReceived,
              framesDecoded: r.framesDecoded,
            })
          }
        })
      } catch { /* ignore */ }
    }, 1000)
  }

  function stopWebCodecsPath() {
    webcodecsActive.value = false
    if (!webcodecsWorker) return
    try { webcodecsWorker.postMessage({ type: 'close' }) } catch { /* ignore */ }
    try { webcodecsWorker.terminate() } catch { /* ignore */ }
    webcodecsWorker = null
  }

  /** Boot the VP9-444 worker, open the `video-bytes` DataChannel, and
   *  forward incoming binary messages to the worker. Called from
   *  `connect()` only when the browser opted in to
   *  `data-channel-vp9-444` AND VP9 profile 1 decode is supported.
   *  Idempotent — a second call while a worker exists is a no-op
   *  (wraps the existing channel + worker pair).
   *
   *  The worker self-decodes against an `OffscreenCanvas`. For Y.3
   *  the canvas is synthetic (created here, never displayed); Y.4
   *  hooks the view's `<canvas>` element via
   *  `vp9_444CanvasEl` + a `transferControlToOffscreen()` swap.
   *  Bytes still flow + frames still decode in the synthetic case,
   *  which is what e2e + integration tests assert against.
   *
   *  Returns the worker handle so tests can drive it directly.
   *
   *  rc.190 — `codecOverride` reuses this whole path for AV1-over-DC
   *  (`AV1_CODEC_STRING`): identical 13-byte wire framing, identical DC
   *  label, the worker's VideoDecoder just gets a different codec
   *  string. Only one DC video transport is active per session, so the
   *  shared worker/stats plumbing can't collide. */
  // ── 2026-07-24 freeze triangulation (round 3) ─────────────────────────────
  // Field: 3-5 s video freezes with a SILENT console — the worker-side stall
  // detector needs chunks to arrive to run at all, so silence is ambiguous
  // between "bytes stopped arriving" (network/SCTP) and "the main thread was
  // blocked so nothing was forwarded" (jank). These two detectors split that:

  /** Network-side delivery-gap detector. `dc.onmessage` runs on the main
   *  thread as bytes come off SCTP; a multi-second silence here (logged once,
   *  on resume) means bytes were NOT arriving → network/SCTP layer. */
  let lastVideoDcMsgMs = 0
  function noteVideoDcDelivery() {
    const now = performance.now()
    if (lastVideoDcMsgMs > 0 && now - lastVideoDcMsgMs > 1500) {
      console.warn(
        '[rc] video DC delivery gap',
        Math.round(now - lastVideoDcMsgMs),
        'ms — no video bytes arrived from the network for this long',
      )
    }
    lastVideoDcMsgMs = now
  }

  /** Self-measuring main-thread jank detector. A 250 ms interval whose tick
   *  arrives late by >1.5 s means the main thread (which also forwards DC
   *  chunks to the worker) was blocked that long → the freeze is page jank,
   *  not network and not the decoder. */
  let jankTimer: ReturnType<typeof setInterval> | null = null
  let jankLastTickMs = 0
  function startJankDetector() {
    if (jankTimer) return
    jankLastTickMs = performance.now()
    jankTimer = setInterval(() => {
      const now = performance.now()
      const gap = now - jankLastTickMs
      if (gap > 1500) {
        console.warn(
          '[rc] MAIN-THREAD STALL ~',
          Math.round(gap),
          'ms — the page (and DC→worker chunk forwarding) was blocked this long',
        )
      }
      jankLastTickMs = now
    }, 250)
    startLongTaskObserver()
  }
  function stopJankDetector() {
    if (jankTimer) {
      clearInterval(jankTimer)
      jankTimer = null
    }
    stopLongTaskObserver()
  }

  // P1 — main-thread long-task accounting. Counts blocking tasks ≥50 ms
  // while a DC path is active; snapshotted into `decodeDiag` on each worker
  // stats window so main-thread jank sits next to the worker's hop timings
  // (the number that decides whether the fps ceiling is main-thread-bound).
  let longTaskObserver: PerformanceObserver | null = null
  let longTaskCount = 0
  let longTaskMs = 0
  let longTaskWindowStartMs = 0
  function startLongTaskObserver() {
    if (longTaskObserver) return
    try {
      longTaskObserver = new PerformanceObserver((list) => {
        for (const e of list.getEntries()) {
          longTaskCount++
          longTaskMs += e.duration
        }
      })
      longTaskObserver.observe({ type: 'longtask', buffered: false })
      longTaskWindowStartMs = performance.now()
    } catch {
      longTaskObserver = null // 'longtask' unsupported — diag shows zeros
    }
  }
  function stopLongTaskObserver() {
    try {
      longTaskObserver?.disconnect()
    } catch {
      /* ignore */
    }
    longTaskObserver = null
    longTaskCount = 0
    longTaskMs = 0
    longTaskWindowStartMs = 0
  }
  function snapshotLongTasks(): { perSec: number; msPerSec: number } {
    const now = performance.now()
    const elapsedSec =
      longTaskWindowStartMs > 0 ? Math.max(0.2, (now - longTaskWindowStartMs) / 1000) : 1
    const perSec = Math.round((longTaskCount / elapsedSec) * 10) / 10
    const msPerSec = Math.round((longTaskMs / elapsedSec) * 10) / 10
    longTaskCount = 0
    longTaskMs = 0
    longTaskWindowStartMs = now
    return { perSec, msPerSec }
  }

  /** P1 — fold one worker stats window into `decodeDiag` for the diag HUD. */
  function updateDecodeDiag(m: {
    paint?: HopWindow
    fwd?: HopWindow
    decode?: HopWindow
    age?: HopWindow | null
    arrival?: HopWindow | null
    viewer?: HopWindow | null
    outGapMaxMs?: number
    decodeQueueSize?: number
    framesDroppedBacklog?: number
    ctxMode?: string
    hostEncode?: HopWindow | null
    hostEncodeUs?: number | null
    lastInputSeq?: number | null
    fecRecovered?: number
    pacerDropped?: number
    losslessTilesApplied?: number
  }) {
    const lt = snapshotLongTasks()
    decodeDiag.value = {
      paint: m.paint ?? null,
      fwd: m.fwd ?? null,
      decode: m.decode ?? null,
      age: m.age ?? null,
      arrival: m.arrival ?? null,
      viewer: m.viewer ?? null,
      probeRttMs: clockBest?.rttMs ?? null,
      outGapMaxMs: typeof m.outGapMaxMs === 'number' ? m.outGapMaxMs : 0,
      queue: typeof m.decodeQueueSize === 'number' ? m.decodeQueueSize : 0,
      droppedTotal: typeof m.framesDroppedBacklog === 'number' ? m.framesDroppedBacklog : 0,
      ctxMode: typeof m.ctxMode === 'string' ? m.ctxMode : 'legacy',
      longTasksPerSec: lt.perSec,
      longTaskMsPerSec: lt.msPerSec,
      hostEncode: m.hostEncode ?? null,
      hostEncodeUs: typeof m.hostEncodeUs === 'number' ? m.hostEncodeUs : null,
      lastInputSeq: typeof m.lastInputSeq === 'number' ? m.lastInputSeq : null,
      fecRecovered: typeof m.fecRecovered === 'number' ? m.fecRecovered : 0,
      pacerDropped: typeof m.pacerDropped === 'number' ? m.pacerDropped : 0,
      losslessTilesApplied: typeof m.losslessTilesApplied === 'number' ? m.losslessTilesApplied : 0,
    }
  }

  function startVp9_444Path(codecOverride?: string): Worker | null {
    if (vp9_444Worker) return vp9_444Worker
    if (!pc) return null
    let worker: Worker
    try {
      worker = new Worker(
        new URL('../workers/rc-vp9-444-worker.ts', import.meta.url),
        { type: 'module' },
      )
    } catch (err) {
      console.warn('[rc] vp9-444 worker construction failed', err)
      return null
    }
    worker.onmessage = (ev) => {
      const msg = ev.data as Record<string, unknown> | undefined
      if (!msg || typeof msg.type !== 'string') return
      if (msg.type === 'bench-probe') {
        onBenchProbe(msg.seq, msg.paintedAt, 'vp9-444')
        return
      }
      if (msg.type === PAINT_GAP_MARKED || msg.type === PAINT_GAP_CLOSED) {
        if (holdGapPath === 'vp9_444' && worker === vp9_444Worker) {
          if (msg.type === PAINT_GAP_MARKED) holdGap?.marked((msg.sinceMs as number | null) ?? null)
          else holdGap?.closed((msg.gapMs as number | null) ?? null)
        }
        return
      }
      if (msg.type === 'request-keyframe') {
        // rc.130 — worker dropped deltas on a decode backlog; ask the agent
        // for a fresh IDR so it can resync.
        requestKeyframe()
        return
      }
      if (msg.type === 'first-frame'
        && typeof msg.width === 'number'
        && typeof msg.height === 'number') {
        mediaIntrinsicW.value = msg.width
        mediaIntrinsicH.value = msg.height
        // Only treat paint to the mounted visible canvas (or legacy messages
        // that omit `surfaceVisible`) as viewer readiness — never the 2x2 synthetic
        // OffscreenCanvas used to bootstrap the worker before mount.
        if (msg.surfaceVisible !== false) {
          vp9_444FramesDecoded.value = Math.max(vp9_444FramesDecoded.value, 1)
          hasMedia.value = true
          markConnect('first_frame')
          logConnectTiming('first-frame')
        }
        console.info('[rc] vp9-444 first frame', msg.width, 'x', msg.height, 'visible:', msg.surfaceVisible !== false)
      } else if (msg.type === 'decoder-configured') {
        // `pref` (round 3) = the hardwareAcceleration ACTUALLY passed to
        // configure() — proves whether the meshharbor-rc-decode-pref A/B took.
        // FR-80 — the worker's log prefix is a legacy name; `msg.codec` is
        // the truth (this worker decodes VP9, AV1 and H.264). The pill reads
        // it until the agent names its encoder.
        dcDecoderCodec.value = typeof msg.codec === 'string' ? msg.codec : null
        console.info('[rc] vp9-444 decoder configured', msg.codec, 'hwAccel:', msg.pref ?? 'no-preference')
      } else if (msg.type === 'decoder-error'
        || msg.type === 'decoder-configure-error'
        || msg.type === 'decode-error') {
        console.warn('[rc] vp9-444 worker', msg.type, msg.error, '— renegotiating transport')
        const vp9NeverDecoded = vp9_444FramesDecoded.value === 0
        const failedTransport = sessionDcTransport
        stopVp9_444Path()
        if (vp9NeverDecoded && failedTransport && failedTransport !== 'auto' && failedTransport !== 'webrtc') {
          failedDcTransports.add(failedTransport)
          // FR-77 — remembered per device × cell across page loads.
          const failedCodec = cellCodecOfTransport(failedTransport)
          if (codecAgentId && failedCodec) {
            rememberCellFailure(codecAgentId, failedCodec, sessionCellChroma, globalThis.navigator?.userAgent ?? '')
          }
          console.warn(`[rc] ${failedTransport} banned for this page (decoder failed before first frame) - reconnecting on the next-best transport`)
          if (lastConnectArgs) scheduleReconnect()
        } else if (lastConnectArgs) {
          // Terminal post-first-frame decoder failure after in-place retries:
          // a DC session's RTP track is a silent placeholder, so reconnect now
          // instead of sitting black until the 45-tick media watchdog.
          console.warn('[rc] vp9-444 terminal decoder failure after first frame — scheduling reconnect')
          scheduleReconnect()
        }
      } else if (msg.type === 'decode-recovering') {
        // FR-131 P2 (upstream FR-135 R1) — the worker replaced the decoder
        // and waits for the key frame it asked for. The path stays up.
        console.warn('[rc] vp9-444 decoder failed:', msg.error, '- recovering in place, attempt', msg.attempt)
      } else if (msg.type === 'decode-recovered') {
        console.info('[rc] vp9-444 decode recovered in', msg.ms, 'ms, attempts', msg.attempts)
      } else if (msg.type === 'frame-rejected') {
        console.warn('[rc] vp9-444 frame rejected', msg)
      } else if (msg.type === 'awaiting-keyframe') {
        // Round 3 — parity with the HEVC handler: these worker messages were
        // silently dropped on the VP9 path, hiding gate activity from the
        // console during field freezes.
        console.info('[rc] vp9-444 awaiting keyframe — dropped', msg.dropped, 'delta(s) while gated')
      } else if (msg.type === 'keyframe-acquired') {
        console.info('[rc] vp9-444 keyframe acquired (dropped', msg.droppedBefore, 'delta(s) before it)')
      } else if (msg.type === 'backlog-drop') {
        console.warn('[rc] vp9-444 backlog drop — decode queue', msg.queue, '— gate re-armed, resync IDR requested (total dropped', msg.dropped, ')')
      } else if (msg.type === 'decode-stall') {
        workerDecodeStalled = true
        // 2026-07-24 — frames are arriving but the decoder produced no
        // output for gapMs with work queued: a decoder/GPU-process stall,
        // NOT transport and NOT the resync gate. Field-diagnosis marker.
        console.warn('[rc] vp9-444 DECODE STALL — no decoder output for', msg.gapMs, 'ms; queue', msg.queue)
      } else if (msg.type === 'decode-stall-recovered') {
        workerDecodeStalled = false
        console.warn('[rc] vp9-444 decode stall recovered after', msg.gapMs, 'ms')
      } else if (msg.type === 'render-fallback') {
        // P7 — GL unavailable/lost for good this session; the worker
        // reverted to 2D or hit unrecoverable WebGL context loss.
        console.warn('[rc] vp9-444 FSR unavailable —', msg.unrecoverable ? 'unrecoverable WebGL loss:' : '2D paint path:', msg.reason)
        if (msg.unrecoverable === true && lastConnectArgs) {
          stopVp9_444Path()
          scheduleReconnect()
        }
      } else if (msg.type === 'frame-decoded') {
        if (msg.surfaceVisible !== false) {
          vp9_444FramesDecoded.value++
        }
      } else if (msg.type === 'stats') {
        // rc.35 — rolling-window bitrate / fps / resolution from the
        // worker. Surfaces the actual DC-receive throughput so the
        // operator can confirm rc.33's AIMD-driven bitrate target
        // is pushing the link as expected.
        const m = msg as {
          bitrateBps?: number
          fps?: number
          width?: number
          height?: number
          bytesReceivedTotal?: number
          framesDroppedBacklog?: number
          decodeQueueSize?: number
          framesDecodedTotal?: number
          visibleFramesDecoded?: number
          surfaceVisible?: boolean
          paint?: HopWindow
          fwd?: HopWindow
          decode?: HopWindow
          // FR-15 — end-to-end paint age window (null until the
          // rc:clock probe locks); rides the decodestat to the agent.
          age?: HopWindow | null
          outGapMaxMs?: number
          ctxMode?: string
          render?: string
          renderW?: number
          renderH?: number
        }
        updateRenderInfo(m)
        vp9_444Stats.value = {
          bitrateBps: typeof m.bitrateBps === 'number' ? m.bitrateBps : 0,
          fps: typeof m.fps === 'number' ? m.fps : 0,
          width: typeof m.width === 'number' ? m.width : 0,
          height: typeof m.height === 'number' ? m.height : 0,
          bytesReceivedTotal: typeof m.bytesReceivedTotal === 'number' ? m.bytesReceivedTotal : 0,
        }
        // Only count frames actually painted onto the mounted visible canvas
        // (when worker reports `visibleFramesDecoded`) so synthetic 2x2 paints
        // cannot satisfy `mediaAdvanced` while the stage is blank.
        const visibleCount =
          typeof m.visibleFramesDecoded === 'number'
            ? m.visibleFramesDecoded
            : m.surfaceVisible === false
              ? 0
              : typeof m.framesDecodedTotal === 'number'
                ? m.framesDecodedTotal
                : 0
        if (visibleCount > 0) {
          vp9_444FramesDecoded.value = Math.max(vp9_444FramesDecoded.value, visibleCount)
        }
        updateDecodeDiag(m)
        // rc.188 — feed the agent this viewer's real decode rate so it caps fps.
        handleDecoderStats(m)
      }
    }
    // rc.61 — pick the codec string based on the agent's advertised
    // chroma format. `'yuv420'` → VP9 profile 0 (`vp09.00.10.08`),
    // `'yuv444'` (default + pre-rc.61 agents) → profile 1
    // (`vp09.01.10.08`). Mismatch with the bitstream the agent
    // actually sends would leave the canvas blank.
    //
    // rc.62 — the user's `vp9Chroma` ref OVERRIDES the agent's
    // advertised default when it's not `'auto'`. The same value was
    // sent as `chroma_pref` in `rc:session.request`, so the agent
    // emits the format we picked.
    let effectiveChroma: string | undefined
    if (vp9Chroma.value === 'yuv420' || vp9Chroma.value === 'yuv444') {
      effectiveChroma = vp9Chroma.value
    } else {
      effectiveChroma = agent?.value?.capabilities?.vp9_chroma
    }
    // rc.190 — an explicit codec override (the AV1 path) wins over the
    // VP9 chroma-derived string.
    const workerCodec =
      codecOverride ?? (effectiveChroma === 'yuv420' ? 'vp09.00.10.08' : 'vp09.01.10.08')

    // Synthetic OffscreenCanvas — keeps the worker fully wired even
    // without a view-side canvas. Y.4 swaps in the visible canvas
    // via vp9_444CanvasEl watcher below.
    try {
      const synthetic = new OffscreenCanvas(2, 2)
      worker.postMessage(
        {
          type: 'init-canvas',
          canvas: synthetic,
          surfaceGen: 0,
          codec: workerCodec,
          decodePref: storedDecodePref(),
          ctxMode: storedCtxMode(),
          perFrameMsg: storedPerFrameMsg(),
          maxQueue: flowParams.maxQueue,
          // FR-17 — negotiated per session; see `sessionChunkFraming`.
          chunkFraming: sessionChunkFraming,
          dcFec: sessionDcFec,
          losslessTiles: sessionLosslessTiles,
          frameTelemetry: sessionFrameTelemetry,
          peerGen: peerGuard.activeGen,
          // FR-16 L4 — resolved per session; see `sessionBench`.
          bench: sessionBench,
          // FR-131 P2 — resolved per session; see `sessionDecodeRecover`.
          decodeRecover: sessionDecodeRecover,
          unorderedVideo: videoDcOptions(sessionChunkFraming, storedUnorderedVideo()).ordered === false,
          // P7 — FSR knobs (sticky across the visible-canvas re-init).
          sharpen: sharpenMode.value,
          sharpness: storedSharpness(),
        },
        [synthetic],
      )
    } catch (err) {
      console.warn('[rc] vp9-444: synthetic OffscreenCanvas init failed', err)
      try { worker.terminate() } catch { /* ignore */ }
      return null
    }
    // Open the DC. Forward binary messages straight through to the
    // worker as ArrayBuffer chunks (transferred, not copied).
    let dc: RTCDataChannel
    try {
      // FR-17 stage B - unordered ONLY when this session negotiated
      // framing; `videoDcOptions` enforces that pairing.
      dc = pc.createDataChannel(
        VP9_444_DC_LABEL,
        videoDcOptions(sessionChunkFraming, storedUnorderedVideo()),
      )
    } catch (err) {
      console.warn('[rc] vp9-444 DC creation failed', err)
      try { worker.terminate() } catch { /* ignore */ }
      return null
    }
    dc.binaryType = 'arraybuffer'
    lastVideoDcMsgMs = 0 // fresh path — don't count the setup silence as a gap
    startJankDetector()
    const channelPeerGen = peerGuard.activeGen
    dc.onmessage = (ev) => {
      if (!peerGuard.acceptsGeneration(channelPeerGen)) return
      if (!(ev.data instanceof ArrayBuffer)) return
      noteVideoDcDelivery()
      try {
        // P1 — sentAt stamps the main→worker forwarding hop (epoch-absolute).
        worker.postMessage(
          {
            type: 'chunk',
            bytes: ev.data,
            sentAt: performance.timeOrigin + performance.now(),
            peerGen: channelPeerGen,
          },
          [ev.data],
        )
      } catch (err) {
        console.warn('[rc] vp9-444 worker post failed', err)
      }
    }
    dc.onopen = () => {
      markConnect('dc_open')
      console.info('[rc] vp9-444 DC opened')
    }
    dc.onclose = () => {
      console.info('[rc] vp9-444 DC closed')
    }
    channels.videoBytes = dc
    vp9_444Worker = worker
    vp9_444Active.value = true
    // FR-1 P7 — the clock offset may already be locked (probe started with
    // the control DC); hand it to the fresh worker.
    pushClockOffset()
    return worker
  }

  function stopVp9_444Path() {
    vp9_444Active.value = false
    vp9_444FramesDecoded.value = 0
    // P7 — drop the viewport reporter + render-path mirror with the path.
    vp9ViewportCleanup?.()
    vp9ViewportCleanup = null
    renderInfo.value = null
    if (!vp9_444Worker) return
    try { vp9_444Worker.postMessage({ type: 'close' }) } catch { /* ignore */ }
    try { vp9_444Worker.terminate() } catch { /* ignore */ }
    vp9_444Worker = null
  }

  /** When the view mounts a real `<canvas>`, swap it in for the
   *  synthetic OffscreenCanvas the worker started with. The worker
   *  treats `init-canvas` as idempotent — second call replaces the
   *  paint target. */
  watch(vp9_444CanvasEl, (el) => {
    vp9ViewportCleanup?.()
    vp9ViewportCleanup = null
    if (!el || !vp9_444Worker) return
    try {
      const off = el.transferControlToOffscreen()
      const nextGen = ++vp9SurfaceGen
      vp9_444Worker.postMessage({ type: 'init-canvas', canvas: off, surfaceGen: nextGen }, [off])
      // P7 — start reporting the element box for the FSR sizing policy.
      vp9ViewportCleanup = startViewportReporter(el, vp9_444Worker)
    } catch (err) {
      console.warn('[rc] vp9-444: transferControlToOffscreen failed — falling back off canvas path', err)
      const failedTransport = sessionDcTransport
      stopVp9_444Path()
      if (failedTransport && failedTransport !== 'auto' && failedTransport !== 'webrtc') {
        failedDcTransports.add(failedTransport)
      }
      if (lastConnectArgs) scheduleReconnect()
    }
  })

  /** rc.78 — boot the HEVC worker, open the `video-bytes` DataChannel,
   *  and forward incoming binary messages to the worker. Mirror of
   *  `startVp9_444Path` for the HEVC transport. Called from
   *  `connect()` only when the browser opted in to
   *  `data-channel-hevc` AND `hevcSupported` resolved true.
   *
   *  Returns the worker handle so tests can drive it directly. */
  function startHevcPath(codecOverride?: string): Worker | null {
    if (hevcWorker) return hevcWorker
    if (!pc) return null
    let worker: Worker
    try {
      worker = new Worker(
        new URL('../workers/rc-hevc-worker.ts', import.meta.url),
        { type: 'module' },
      )
    } catch (err) {
      console.warn('[rc] hevc worker construction failed', err)
      return null
    }
    worker.onmessage = (ev) => {
      const msg = ev.data as Record<string, unknown> | undefined
      if (!msg || typeof msg.type !== 'string') return
      if (msg.type === 'bench-probe') {
        onBenchProbe(msg.seq, msg.paintedAt, 'hevc')
        return
      }
      if (msg.type === PAINT_GAP_MARKED || msg.type === PAINT_GAP_CLOSED) {
        if (holdGapPath === 'hevc' && worker === hevcWorker) {
          if (msg.type === PAINT_GAP_MARKED) holdGap?.marked((msg.sinceMs as number | null) ?? null)
          else holdGap?.closed((msg.gapMs as number | null) ?? null)
        }
        return
      }
      if (msg.type === 'request-keyframe') {
        // rc.130 — worker dropped deltas on a decode backlog; ask the agent
        // for a fresh IDR so it can resync.
        requestKeyframe()
        return
      }
      if (msg.type === 'first-frame'
        && typeof msg.width === 'number'
        && typeof msg.height === 'number') {
        mediaIntrinsicW.value = msg.width
        mediaIntrinsicH.value = msg.height
        if (msg.surfaceVisible !== false) {
          hevcFramesDecoded.value = Math.max(hevcFramesDecoded.value, 1)
          hasMedia.value = true
          markConnect('first_frame')
          logConnectTiming('first-frame')
        }
        console.info(
          '[rc] hevc first frame', msg.width, 'x', msg.height,
          '| surfaceVisible', msg.surfaceVisible !== false,
          '| coded', msg.coded, 'display', msg.display, 'visibleRect', msg.visible,
          '| crop', msg.crop, 'rewrapped', msg.rewrapped,
        )
      } else if (msg.type === 'decoder-configured') {
        // `pref` (round 3) — see the vp9-444 handler.
        dcDecoderCodec.value = typeof msg.codec === 'string' ? msg.codec : null
        console.info('[rc] hevc decoder configured', msg.codec, 'hwAccel:', msg.pref ?? 'no-preference')
      } else if (msg.type === 'decoder-error'
        || msg.type === 'decoder-configure-error'
        || msg.type === 'decode-error') {
        console.warn('[rc] hevc worker', msg.type, msg.error, '— renegotiating transport')
        const hevcNeverDecoded = hevcFramesDecoded.value === 0
        stopHevcPath()
        if (hevcNeverDecoded) {
          failedDcTransports.add('data-channel-hevc')
          // FR-77 — remembered per device × cell (a Rext failure bans only
          // the 4:4:4 cell; the 4:2:0 path is a different decoder profile).
          if (codecAgentId) {
            rememberCellFailure(codecAgentId, 'hevc', sessionCellChroma, globalThis.navigator?.userAgent ?? '')
          }
          console.warn('[rc] data-channel-hevc banned for this page (decoder failed before first frame) - reconnecting on the next-best transport')
          if (lastConnectArgs) scheduleReconnect()
        } else if (lastConnectArgs) {
          console.warn('[rc] hevc terminal decoder failure after first frame — scheduling reconnect')
          scheduleReconnect()
        }
      } else if (msg.type === 'decode-recovering') {
        // FR-131 P2 — see the vp9-444 handler.
        console.warn('[rc] hevc decoder failed:', msg.error, '- recovering in place, attempt', msg.attempt)
      } else if (msg.type === 'decode-recovered') {
        console.info('[rc] hevc decode recovered in', msg.ms, 'ms, attempts', msg.attempts)
      } else if (msg.type === 'frame-rejected') {
        console.warn('[rc] hevc frame rejected', msg)
      } else if (msg.type === 'awaiting-keyframe') {
        // rc.103 — the leading-delta gate is dropping deltas while it waits
        // for the first IDR (async-encoder DC-open race). Expected for a
        // few frames right after "hevc DC opened"; a high/growing count
        // means the agent isn't shipping an IDR (check encoder forced-idr).
        console.info('[rc] hevc awaiting keyframe — dropped', msg.dropped, 'leading delta(s)')
      } else if (msg.type === 'keyframe-acquired') {
        console.info('[rc] hevc first keyframe acquired (dropped', msg.droppedBefore, 'leading delta(s))')
      } else if (msg.type === 'backlog-drop') {
        // Round 3 — was silently dropped; parity with the vp9-444 handler.
        console.warn('[rc] hevc backlog drop — decode queue', msg.queue, '— gate re-armed, resync IDR requested (total dropped', msg.dropped, ')')
      } else if (msg.type === 'decode-stall') {
        workerDecodeStalled = true
        // 2026-07-24 — see the vp9-444 handler: decoder/GPU-process stall
        // marker (frames arriving, work queued, no output for gapMs).
        console.warn('[rc] hevc DECODE STALL — no decoder output for', msg.gapMs, 'ms; queue', msg.queue)
      } else if (msg.type === 'decode-stall-recovered') {
        workerDecodeStalled = false
        console.warn('[rc] hevc decode stall recovered after', msg.gapMs, 'ms')
      } else if (msg.type === 'render-fallback') {
        // P7 — GL unavailable/lost for good this session; the worker
        // reverted to 2D or hit unrecoverable WebGL context loss.
        console.warn('[rc] hevc FSR unavailable —', msg.unrecoverable ? 'unrecoverable WebGL loss:' : '2D paint path:', msg.reason)
        if (msg.unrecoverable === true && lastConnectArgs) {
          stopHevcPath()
          scheduleReconnect()
        }
      } else if (msg.type === 'frame-decoded') {
        if (msg.surfaceVisible !== false) {
          hevcFramesDecoded.value++
        }
      } else if (msg.type === 'stats') {
        const m = msg as {
          bitrateBps?: number
          fps?: number
          width?: number
          height?: number
          bytesReceivedTotal?: number
          framesDroppedBacklog?: number
          decodeQueueSize?: number
          framesDecodedTotal?: number
          visibleFramesDecoded?: number
          surfaceVisible?: boolean
          paint?: HopWindow
          fwd?: HopWindow
          decode?: HopWindow
          // FR-15 — end-to-end paint age window (null until the
          // rc:clock probe locks); rides the decodestat to the agent.
          age?: HopWindow | null
          outGapMaxMs?: number
          ctxMode?: string
          render?: string
          renderW?: number
          renderH?: number
        }
        updateRenderInfo(m)
        hevcStats.value = {
          bitrateBps: typeof m.bitrateBps === 'number' ? m.bitrateBps : 0,
          fps: typeof m.fps === 'number' ? m.fps : 0,
          width: typeof m.width === 'number' ? m.width : 0,
          height: typeof m.height === 'number' ? m.height : 0,
          bytesReceivedTotal: typeof m.bytesReceivedTotal === 'number' ? m.bytesReceivedTotal : 0,
        }
        const visibleCount =
          typeof m.visibleFramesDecoded === 'number'
            ? m.visibleFramesDecoded
            : m.surfaceVisible === false
              ? 0
              : typeof m.framesDecodedTotal === 'number'
                ? m.framesDecodedTotal
                : 0
        if (visibleCount > 0) {
          hevcFramesDecoded.value = Math.max(hevcFramesDecoded.value, visibleCount)
        }
        updateDecodeDiag(m)
        // rc.188 — feed the agent this viewer's real decode rate so it caps fps.
        handleDecoderStats(m)
      }
    }
    // Synthetic OffscreenCanvas — keeps the worker fully wired even
    // without a view-side canvas. rc.79+ swaps in the visible canvas
    // via hevcCanvasEl watcher below.
    try {
      const synthetic = new OffscreenCanvas(2, 2)
      worker.postMessage(
        {
          type: 'init-canvas',
          canvas: synthetic,
          surfaceGen: 0,
          // P7 — Rext 4:4:4 sessions override the Main-profile default
          // (hev1.4.10.L153.B0 vs hev1.1.6.L153.B0); undefined keeps it.
          codec: codecOverride,
          decodePref: storedDecodePref(),
          ctxMode: storedCtxMode(),
          perFrameMsg: storedPerFrameMsg(),
          maxQueue: flowParams.maxQueue,
          // FR-17 — negotiated per session; see `sessionChunkFraming`.
          chunkFraming: sessionChunkFraming,
          dcFec: sessionDcFec,
          losslessTiles: sessionLosslessTiles,
          frameTelemetry: sessionFrameTelemetry,
          peerGen: peerGuard.activeGen,
          // FR-16 L4 — resolved per session; see `sessionBench`.
          bench: sessionBench,
          // FR-131 P2 — resolved per session; see `sessionDecodeRecover`.
          decodeRecover: sessionDecodeRecover,
          unorderedVideo: videoDcOptions(sessionChunkFraming, storedUnorderedVideo()).ordered === false,
          // P7 — FSR knobs (sticky across the visible-canvas re-init).
          sharpen: sharpenMode.value,
          sharpness: storedSharpness(),
        },
        [synthetic],
      )
    } catch (err) {
      console.warn('[rc] hevc: synthetic OffscreenCanvas init failed', err)
      try { worker.terminate() } catch { /* ignore */ }
      return null
    }
    // Open the same `video-bytes` DC the VP9-444 path uses — the
    // agent's `media_pump_hevc_dc` writes there based on the
    // negotiated_transport. Browser opens unconditionally; the
    // agent stays silent if it picked the WebRTC track instead.
    let dc: RTCDataChannel
    try {
      // FR-17 stage B - unordered ONLY when this session negotiated
      // framing; `videoDcOptions` enforces that pairing.
      dc = pc.createDataChannel(
        VP9_444_DC_LABEL,
        videoDcOptions(sessionChunkFraming, storedUnorderedVideo()),
      )
    } catch (err) {
      console.warn('[rc] hevc DC creation failed', err)
      try { worker.terminate() } catch { /* ignore */ }
      return null
    }
    dc.binaryType = 'arraybuffer'
    lastVideoDcMsgMs = 0 // fresh path — don't count the setup silence as a gap
    startJankDetector()
    const channelPeerGen = peerGuard.activeGen
    dc.onmessage = (ev) => {
      if (!peerGuard.acceptsGeneration(channelPeerGen)) return
      if (!(ev.data instanceof ArrayBuffer)) return
      noteVideoDcDelivery()
      try {
        // P1 — sentAt stamps the main→worker forwarding hop (epoch-absolute).
        worker.postMessage(
          {
            type: 'chunk',
            bytes: ev.data,
            sentAt: performance.timeOrigin + performance.now(),
            peerGen: channelPeerGen,
          },
          [ev.data],
        )
      } catch (err) {
        console.warn('[rc] hevc worker post failed', err)
      }
    }
    dc.onopen = () => {
      markConnect('dc_open')
      console.info('[rc] hevc DC opened')
    }
    dc.onclose = () => {
      console.info('[rc] hevc DC closed')
    }
    channels.videoBytes = dc
    hevcWorker = worker
    hevcActive.value = true
    // FR-1 P7 — the clock offset may already be locked (probe started with
    // the control DC); hand it to the fresh worker.
    pushClockOffset()
    return worker
  }

  function stopHevcPath() {
    hevcActive.value = false
    hevcFramesDecoded.value = 0
    // P7 — drop the viewport reporter + render-path mirror with the path.
    hevcViewportCleanup?.()
    hevcViewportCleanup = null
    renderInfo.value = null
    if (!hevcWorker) return
    try { hevcWorker.postMessage({ type: 'close' }) } catch { /* ignore */ }
    try { hevcWorker.terminate() } catch { /* ignore */ }
    hevcWorker = null
  }

  watch(hevcCanvasEl, (el) => {
    hevcViewportCleanup?.()
    hevcViewportCleanup = null
    if (!el || !hevcWorker) return
    try {
      const off = el.transferControlToOffscreen()
      const nextGen = ++hevcSurfaceGen
      hevcWorker.postMessage({ type: 'init-canvas', canvas: off, surfaceGen: nextGen }, [off])
      // P7 — start reporting the element box for the FSR sizing policy.
      hevcViewportCleanup = startViewportReporter(el, hevcWorker)
    } catch (err) {
      console.warn('[rc] hevc: transferControlToOffscreen failed — falling back off canvas path', err)
      stopHevcPath()
      failedDcTransports.add('data-channel-hevc')
      if (lastConnectArgs) scheduleReconnect()
    }
  })

  // Late-canvas watcher. The transform is installed eagerly in
  // pc.ontrack, but the canvas is gated on phase === 'connected'
  // so it mounts after ontrack fires. When it mounts, hand the
  // OffscreenCanvas to the already-running worker so it can start
  // painting what it's been decoding.
  watch(webcodecsCanvasEl, (el) => {
    if (!el || !webcodecsWorker) return
    attachCanvasToWorker(el)
  })

  let statsInFlight = false
  function startStatsPoll() {
    if (statsTimer !== null) return
    statsTimer = setInterval(async () => {
      if (!pc || statsInFlight) return
      statsInFlight = true
      // FR-1 P7 — clock probe rides the stats cadence (no-op until the
      // control DC opens; old agents ignore the verb).
      sendClockProbe()
      try {
        const report = await pc.getStats()
        const snap = extractStatsSnapshot(report, statsPrevBytes, statsPrevTsMs)
        stats.value = snap.next
        statsPrevBytes = snap.bytes
        statsPrevTsMs = snap.tsMs
        statsTransportBytes = transportBytesReceived(report)
        latestQualitySample = extractSessionQualitySample(report, lastQualitySentPrev)
        sendSessionQuality({ escaped: false })
      } catch {
        /* getStats() can reject during teardown — just wait for next tick */
      } finally {
        statsInFlight = false
      }
    }, STATS_POLL_MS)
  }

  /**
   * Decode a `cursor:shape` payload into an `ImageBitmap` and stash
   * it in the cursor shape cache. Fire-and-forget: a failed decode
   * leaves the cache unchanged so the paint loop keeps drawing the
   * previous shape (visually: a brief cursor freeze, not a crash).
   */
  async function applyCursorShape(
    msg: Record<string, unknown>,
  ): Promise<void> {
    const id = Number(msg.id)
    const w = Number(msg.w)
    const h = Number(msg.h)
    const hx = Number(msg.hx)
    const hy = Number(msg.hy)
    const b64 = msg.bgra
    if (!Number.isFinite(id) || !Number.isFinite(w) || !Number.isFinite(h) || typeof b64 !== 'string') {
      return
    }
    // Skip if we already have this shape cached — agent should only
    // send it on change but defensive.
    if (cursor.value.shapes.has(id)) return
    try {
      const bgra = base64ToBytes(b64)
      if (bgra.length < w * h * 4) return
      // Swizzle BGRA → RGBA for ImageData. Done in-place on a copy
      // so the original buffer is reusable.
      const rgba = new Uint8ClampedArray(w * h * 4)
      for (let i = 0; i < w * h; i++) {
        rgba[i * 4 + 0] = bgra[i * 4 + 2]! // R
        rgba[i * 4 + 1] = bgra[i * 4 + 1]! // G
        rgba[i * 4 + 2] = bgra[i * 4 + 0]! // B
        rgba[i * 4 + 3] = bgra[i * 4 + 3]! // A
      }
      const imgData = new ImageData(rgba, w, h)
      const bitmap = await createImageBitmap(imgData)
      // Mutate the Map in place + replace the ref to trigger Vue
      // reactivity (shallowRef would be nicer; ref + new object
      // reference works today).
      const cssKw = typeof msg.css === 'string' ? msg.css : undefined
      const shapes = new Map(cursor.value.shapes)
      shapes.set(id, { bitmap, hotspotX: hx, hotspotY: hy, css: cssKw })
      cursor.value = { ...cursor.value, shapes }
    } catch {
      /* decode failed — skip this shape update */
    }
  }

  function stopStatsPoll() {
    if (statsTimer !== null) {
      clearInterval(statsTimer)
      statsTimer = null
    }
    statsInFlight = false
    statsPrevBytes = 0
    statsPrevTsMs = 0
    statsTransportBytes = 0
    stats.value = { ...EMPTY_STATS }
  }

  /** Buffer ICE candidates that arrive before we've set a remote
   *  description, otherwise addIceCandidate throws. */
  const pendingRemoteIce: RTCIceCandidateInit[] = []
  let remoteDescriptionSet = false
  /** Buffer local trickle ICE candidates emitted by `livePc.onicecandidate`
   *  between `await livePc.setLocalDescription(offer)` and `ws.sendRaw(offerFrame)`
   *  (while `await transportMac(...)` / `await offerAsk(...)` are in flight),
   *  so `rc:ice` never arrives at the agent before `rc:sdp.offer`. */
  const localIceOutbox = createLocalIceOutbox((msg) => ws.sendRaw(msg))

  // Multi-user P3: THIS composable's unsubscribers. Registration is
  // multi-subscriber now (ws.ts Set-based registry), so teardown must
  // remove only OUR handlers — the old type-wide offRcMessage nuked a
  // sibling composable's live handlers (device modal over the RC page,
  // HMR double-mount).
  let rcUnsubs: Array<() => void> = []

  type StandbyPeerState = {
    gen: number
    sessionId: string | null
    pc: RTCPeerConnection
    channels: Record<string, RTCDataChannel>
    probeWorker: Worker | null
    pendingIce: RTCIceCandidateInit[]
    localIce: RTCIceCandidateInit[]
    remoteDescriptionSet: boolean
    answerAccepted: boolean
    offerSent: boolean
    videoTrack: MediaStreamTrack | null
    videoReceiver: RTCRtpReceiver | null
    cleanupVideoProbe: (() => void) | null
    audioTrack: MediaStreamTrack | null
    recentVideoChunks: ArrayBuffer[]
    permissions: string | null
    filesGranted: boolean
    recordRefused: string | null
    privacyRefused: string | null
    featuresRefused: Record<string, string>
    peerAuthAsked: { sessionId: string; nonce: string; offerFingerprint: string; agentId: string; userId: string } | null
  }
  let standbySession: StandbyPeerState | null = null
  let standbyRequestTemplate: {
    agentId: string
    permissions: string
    browserCaps: string[]
    preferredTransport: RcVideoTransport | null
    chromaOverride: string | null
    hevcRextPick: boolean
    h264_444Pick: boolean
    h264DcCodec: string | null
    silentMonitor: boolean
    audioEnabled: boolean
  } | null = null
  let activeFilesChannel: RTCDataChannel | null = null
  let bindFilesChannel: ((ch: RTCDataChannel) => void) | null = null
  let bindClipboardChannel: ((ch: RTCDataChannel) => void) | null = null

  function resetActiveDecoder(): void {
    const targetWorker = hevcWorker ?? vp9_444Worker
    if (!targetWorker) return
    try {
      targetWorker.postMessage({
        type: 'reset-decoder',
        peerGen: peerGuard.activeGen,
        chunkFraming: sessionChunkFraming,
        dcFec: sessionDcFec,
        losslessTiles: sessionLosslessTiles,
        frameTelemetry: sessionFrameTelemetry,
      })
      requestKeyframe()
    } catch {
      /* worker torn down mid-reset */
    }
  }

  function closePeerAndChannels(
    targetPc: RTCPeerConnection | null,
    targetChannels: Record<string, RTCDataChannel | undefined>,
  ): void {
    for (const ch of Object.values(targetChannels)) {
      if (!ch) continue
      ch.onopen = null
      ch.onclose = null
      ch.onmessage = null
      try { ch.close() } catch { /* ignore */ }
    }
    if (targetPc) {
      targetPc.ontrack = null
      targetPc.onicecandidate = null
      targetPc.onconnectionstatechange = null
      targetPc.oniceconnectionstatechange = null
      try { targetPc.close() } catch { /* ignore */ }
    }
  }

  function abortStandbyHandover(gen?: number, reason = 'standby_aborted'): void {
    const s = standbySession
    if (!s) {
      peerGuard.abortStandby(gen)
      standbyHandoverActive.value = false
      return
    }
    if (gen !== undefined && s.gen !== gen) return
    standbySession = null
    standbyHandoverActive.value = false
    peerGuard.abortStandby(s.gen)
    s.cleanupVideoProbe?.()
    s.cleanupVideoProbe = null
    if (s.probeWorker) {
      s.probeWorker.onmessage = null
      try { s.probeWorker.postMessage({ type: 'close' }) } catch { /* ignore */ }
      try { s.probeWorker.terminate() } catch { /* ignore */ }
      s.probeWorker = null
    }
    if (s.sessionId && reason !== 'signaling_error' && ws.status === 'connected') {
      try {
        ws.sendRaw({ t: 'rc:terminate', session_id: s.sessionId, reason })
      } catch { /* socket closing */ }
    }
    closePeerAndChannels(s.pc, s.channels)
  }

  function attachPrimaryPcListeners(targetPc: RTCPeerConnection, peerGen: number): void {
    targetPc.ontrack = (ev) => {
      if (!peerGuard.acceptsGeneration(peerGen) || pc !== targetPc) return
      if (ev.track.kind === 'audio') {
        remoteAudioStream.value = new MediaStream([ev.track])
        return
      }
      remoteStream.value = new MediaStream([ev.track])
      hasMedia.value = true
      const wantsWebCodecs =
        sessionDcTransport == null
        && renderPath.value === 'webcodecs'
        && webcodecsSupported.value
        && ev.track.kind === 'video'
      if (wantsWebCodecs) {
        try {
          const receiver = ev.receiver as RTCRtpReceiver & {
            jitterBufferTarget?: number | null
            playoutDelayHint?: number | null
          }
          receiver.jitterBufferTarget = 0
          receiver.playoutDelayHint = 0
        } catch { /* best-effort */ }
        if (installWebCodecsTransform(ev.receiver)) {
          return
        }
      }
      try {
        const receiver = ev.receiver as RTCRtpReceiver & {
          jitterBufferTarget?: number | null
          playoutDelayHint?: number | null
        }
        receiver.jitterBufferTarget = 0
        receiver.playoutDelayHint = 0
      } catch {
        // Best-effort — browser will use its own adaptive default.
      }
      try {
        ;(ev.track as MediaStreamTrack & { contentHint?: string }).contentHint = 'motion'
      } catch {
        /* ignore */
      }
    }

    targetPc.onicecandidate = (ev) => {
      if (!peerGuard.acceptsGeneration(peerGen) || pc !== targetPc) return
      if (!sessionId.value) return
      if (hold.holding()) return
      if (!ev.candidate) return
      localIceOutbox.onCandidate(sessionId.value, ev.candidate.toJSON())
    }

    targetPc.onconnectionstatechange = () => {
      if (!peerGuard.acceptsGeneration(peerGen) || pc !== targetPc) return
      const state = targetPc.connectionState
      if (!state) return
      if (state === 'connected') {
        markConnect('pc_connected')
        phase.value = 'connected'
        continuesFromId = null
        continuesUntilMs = 0
        if (ws.status !== 'connected') hold.socketDown()
        if (isKeptSleepNotice(mediaWaiting.value, Date.now())) mediaWaiting.value = null
        cancelReconnect({ keepAttempts: true })
        clearPcDisconnectedTimer()
        clearSignalingTimeout()
        startMediaWatchdog()
      } else if (state === 'disconnected') {
        if (pcDisconnectedTimer === null) {
          pcDisconnectedTimer = setTimeout(() => {
            pcDisconnectedTimer = null
            if (peerGuard.acceptsGeneration(peerGen) && pc === targetPc && targetPc.connectionState === 'disconnected') {
              console.warn('[rc] peer sat in \'disconnected\' past grace — re-creating session')
              scheduleReconnect()
            }
          }, RC_PC_DISCONNECTED_GRACE_MS)
        }
      } else if (state === 'failed') {
        clearPcDisconnectedTimer()
        scheduleReconnect()
      } else if (state === 'closed' && phase.value !== 'error' && phase.value !== 'closed' && phase.value !== 'reconnecting') {
        phase.value = 'closed'
        teardown()
      }
    }

    targetPc.oniceconnectionstatechange = () => {
      if (!peerGuard.acceptsGeneration(peerGen) || pc !== targetPc) return
      if (targetPc.iceConnectionState === 'failed') {
        clearPcDisconnectedTimer()
        scheduleReconnect()
      }
    }
  }

  function updateInputChannelOpen(): void {
    inputChannelOpen.value =
      channels.input?.readyState === 'open' || channels.inputReliable?.readyState === 'open'
  }

  function attachInputChannelHandlers(
    inputCh: RTCDataChannel,
    inputReliableCh: RTCDataChannel | undefined,
    peerGen: number,
  ): void {
    updateInputChannelOpen()
    inputCh.onopen = () => {
      if (!peerGuard.acceptsGeneration(peerGen) || channels.input !== inputCh) return
      updateInputChannelOpen()
      startBench()
    }
    inputCh.onclose = () => {
      if (!peerGuard.acceptsGeneration(peerGen) || channels.input !== inputCh) return
      activeReleaseHeldInputs?.()
      updateInputChannelOpen()
      stopBench()
    }
    if (inputReliableCh) {
      inputReliableCh.onopen = () => {
        if (!peerGuard.acceptsGeneration(peerGen) || channels.inputReliable !== inputReliableCh) return
        updateInputChannelOpen()
        flushPendingReliableInput(inputReliableCh)
      }
      inputReliableCh.onclose = () => {
        if (!peerGuard.acceptsGeneration(peerGen) || channels.inputReliable !== inputReliableCh) return
        pendingReliableInput.length = 0
        activeReleaseHeldInputs?.()
        updateInputChannelOpen()
      }
    }
  }

  function attachCursorChannelHandlers(cursorCh: RTCDataChannel, peerGen: number): void {
    hostCursorHidden.value = false
    hostCursorClipped.value = false
    hostCursorTracked = false
    cursorCh.onmessage = (ev) => {
      if (!peerGuard.acceptsGeneration(peerGen) || channels.cursor !== cursorCh) return
      lastControlOrCursorInboundMs = performance.now()
      if (typeof ev.data !== 'string') return
      let msg: { t?: string } & Record<string, unknown>
      try {
        msg = JSON.parse(ev.data)
      } catch {
        return
      }
      if (msg.t === 'cursor:pos') {
        const id = Number(msg.id)
        const x = Number(msg.x)
        const y = Number(msg.y)
        if (Number.isFinite(id) && Number.isFinite(x) && Number.isFinite(y)) {
          cursor.value = { ...cursor.value, pos: { id, x, y } }
        }
        hostCursorTracked = true
        onHostCursorShown()
      } else if (msg.t === 'cursor:peer') {
        const sid = typeof msg.sid === 'string' ? msg.sid : ''
        const x = Number(msg.x)
        const y = Number(msg.y)
        if (sid && Number.isFinite(x) && Number.isFinite(y)) {
          peerCursors.value = {
            ...peerCursors.value,
            [sid]: {
              name: typeof msg.name === 'string' ? msg.name : '',
              x,
              y,
              mon: Number.isFinite(Number(msg.mon)) ? Number(msg.mon) : 0,
              ts: Date.now(),
            },
          }
        }
      } else if (msg.t === 'cursor:shape') {
        hostCursorTracked = true
        void applyCursorShape(msg)
      } else if (msg.t === 'cursor:hide') {
        cursor.value = { ...cursor.value, pos: null }
        hostCursorHidden.value = true
      } else if (sessionCursorClip && msg.t === 'cursor:clip') {
        const confined = msg.confined === true
        hostCursorClipped.value = confined
        if (confined) {
          hostCursorTracked = true
        } else {
          relativeAutoSuppressed = false
          if (!hostCursorHidden.value && relativeMouse.value && relativeMouseAuto.value) {
            exitRelativeMouse()
          }
        }
      }
    }
  }

  function attachControlChannelHandlers(
    controlCh: RTCDataChannel,
    controlPc: RTCPeerConnection,
    peerGen: number,
  ): void {
    controlCh.onopen = () => {
      if (!peerGuard.acceptsGeneration(peerGen) || channels.control !== controlCh) return
      markConnect('dc_open')
      sendQualityPreference()
      const dm = heldDisplayMatch.take()
      if (dm) sendDisplayMatch(dm.value)
      if (!shouldSuppressFitForDisplayMatch(Boolean(dm?.value))) {
        sendResolutionPreference()
      }
      sendPriorityPreference()
      sendFrameRatePreference()
    }
    controlCh.onclose = () => {
      if (!peerGuard.acceptsGeneration(peerGen) || channels.control !== controlCh) return
      if (phase.value === 'connected') {
        console.warn('[rc] control channel closed mid-session — re-creating session')
        scheduleReconnect()
      }
    }
    controlCh.onmessage = (ev) => {
      if (!peerGuard.acceptsGeneration(peerGen) || channels.control !== controlCh) return
      lastControlOrCursorInboundMs = performance.now()
      if (typeof ev.data === 'string') {
        // eslint-disable-next-line no-console
        console.log(
          '[rc:control] inbound:',
          ev.data.length > 200 ? ev.data.slice(0, 200) + '…' : ev.data
        )
        try {
          const raw = JSON.parse(ev.data) as { t?: string; child_id?: string }
          if (raw?.t === 'rc:file.child.register.ack') {
            if (pendingChildRegister) {
              clearTimeout(pendingChildRegister.timer)
              const r = pendingChildRegister
              pendingChildRegister = null
              fileChildRegistered = true
              r.resolve()
            }
            return
          }
          if (raw?.t === 'rc:file.child.prepare.ack' && typeof raw.child_id === 'string') {
            const w = pendingChildPrepare.get(raw.child_id)
            if (w) {
              clearTimeout(w.timer)
              pendingChildPrepare.delete(raw.child_id)
              w.resolve()
            }
            return
          }
        } catch {
          /* fall through to parseControlInbound */
        }
      }
      const parsed = parseControlInbound(ev.data)
      if (parsed?.kind === 'host_locked') {
        hostLocked.value = parsed.locked
        hostLockedInput.value = parsed.input
      } else if (parsed?.kind === 'desktop_note') {
        desktopNote.value = { code: parsed.code, text: parsed.text }
        console.warn('[rc] host desktop:', parsed.code, parsed.text)
      } else if (parsed?.kind === 'keep_busy') {
        keepBusy.value = parsed.state
      } else if (parsed?.kind === 'display_match') {
        displayMatchState.value = parsed.state
      } else if (parsed?.kind === 'clock_echo') {
        handleClockEcho(parsed.t0, parsed.agentUs)
      } else if (parsed?.kind === 'desktop_changed') {
        currentDesktop.value = parsed.name
      } else if (parsed?.kind === 'layout') {
        remoteLayout.value = {
          activeHkl: parsed.activeHkl,
          activeTag: parsed.activeTag,
          installed: parsed.installed,
        }
      } else if (parsed?.kind === 'video_info') {
        videoInfo.value = parsed.info
        console.info('[rc] video-info', parsed.info)
        const swFps = parsed.info.sw_sustain_fps
        if (
          typeof swFps === 'number'
          && swFps < SW_SUSTAIN_PICK_FLOOR_FPS
          && liveVp9SwSustainFps === undefined
        ) {
          liveVp9SwSustainFps = swFps
          if (videoTransport.value === 'auto'
            && sessionDcTransport === 'data-channel-vp9-444'
            && parsed.info.encoder === 'libvpx'
            && lastConnectArgs) {
            console.warn(`[rc] this host's software VP9 delivers ${swFps} fps even at its smallest size - reconnecting on H.264`)
            notice.value = `This device's processor cannot keep up with VP9 (${swFps} fps measured) - switching to H.264...`
            scheduleReconnect()
          }
        }
      } else if (parsed?.kind === 'media_unavailable') {
        mediaUnavailable.value = parsed.reason
        mediaWaiting.value = null
        console.warn(
          `[rc] the host cannot capture its screen (${parsed.reason.code}) — ${parsed.reason.hint}`,
          parsed.reason.detail,
        )
        deadAirStreak.value = 0
        reconnectAttempt.value = 0
        notice.value = null
      } else if (parsed?.kind === 'audio_unavailable') {
        audioUnavailable.value = parsed.reason
        console.warn(
          `[rc] the host sends no sound (${parsed.reason.code}) — ${parsed.reason.hint}`,
          parsed.reason.detail,
        )
      } else if (parsed?.kind === 'media_waiting') {
        mediaWaiting.value = {
          for: parsed.for,
          deadlineMs: Date.now() + parsed.waitsMs,
          hint: parsed.hint,
        }
        mediaWaitingSinceMs = Date.now()
        console.info(
          `[rc] the host is waiting for the person at the screen (${parsed.for}), up to ${Math.round(parsed.waitsMs / 1000)} s`,
        )
        deadAirStreak.value = 0
        reconnectAttempt.value = 0
        notice.value = null
      } else if (parsed?.kind === 'ended') {
        onDeviceEnded(parsed.reason, parsed.limit, controlPc, parsed.etaMs, parsed.toVersion)
      } else if (parsed?.kind === 'idle') {
        idleEndsAt.value = parsed.endsInMs === null ? null : Date.now() + parsed.endsInMs
      } else if (parsed?.kind === 'input_reach') {
        inputReach.value = parsed.reach
        console.warn(`[rc] input reaches ${parsed.reach.reach} of this desktop — ${parsed.reach.reason}`)
      } else if (parsed?.kind === 'control_state') {
        controlState.value = parsed.state
        const live = new Set(parsed.state.participants.map((p) => p.session))
        const next: Record<string, PeerCursor> = {}
        for (const [sid, p] of Object.entries(peerCursors.value)) {
          if (live.has(sid)) next[sid] = p
        }
        peerCursors.value = next
      } else if (parsed?.kind === 'logs_fetch_reply') {
        agentLogs.value = parsed.reply
        agentLogsLoading.value = false
        const resolve = pendingLogsResolver
        pendingLogsResolver = null
        if (resolve) resolve(parsed.reply)
      } else if (parsed?.kind === 'logs_fetch_start') {
        streamingLogsAcc = {
          ok: true,
          path: parsed.path,
          lines: [],
          truncated: parsed.truncated,
        }
      } else if (parsed?.kind === 'logs_fetch_chunk') {
        if (streamingLogsAcc && streamingLogsAcc.lines) {
          streamingLogsAcc.lines.push(...parsed.lines)
        }
      } else if (parsed?.kind === 'logs_fetch_end') {
        const reply = streamingLogsAcc ?? { ok: false, error: 'no start envelope' }
        streamingLogsAcc = null
        agentLogs.value = reply
        agentLogsLoading.value = false
        const resolve = pendingLogsResolver
        pendingLogsResolver = null
        if (resolve) resolve(reply)
      } else if (parsed?.kind === 'apps_list_reply') {
        appsLoading.value = false
        appsSupported.value = parsed.reply.supported
        appsCoverage.value = parsed.reply.coverage ?? null
        if (parsed.reply.ok) {
          remoteWindows.value = parsed.reply.windows
          launchableApps.value = parsed.reply.launchable
          appsError.value = parsed.reply.supported
            ? null
            : (parsed.reply.unavailable?.reason ?? APPS_UNAVAILABLE_NO_REASON)
        } else {
          appsError.value = parsed.reply.error ?? 'apps list failed'
        }
        if (parsed.id) settleAppsRequest(parsed.id)?.resolve(parsed.reply)
      } else if (parsed?.kind === 'apps_focus_reply') {
        if (parsed.id) settleAppsRequest(parsed.id)?.resolve(parsed.reply)
      } else if (parsed?.kind === 'apps_launch_reply') {
        if (parsed.id) settleAppsRequest(parsed.id)?.resolve(parsed.reply)
      }
    }
  }

  function startStandbyRtpFrameProbe(
    s: StandbyPeerState,
    standbyGen: number,
    track: MediaStreamTrack,
    receiver?: RTCRtpReceiver | null,
  ): void {
    s.cleanupVideoProbe?.()
    s.cleanupVideoProbe = null
    let settled = false
    let pollTimer: ReturnType<typeof setInterval> | null = null
    let probeVideo: HTMLVideoElement | null = null
    let rvfcHandle: number | null = null

    const cleanup = () => {
      settled = true
      if (pollTimer !== null) {
        clearInterval(pollTimer)
        pollTimer = null
      }
      if (probeVideo) {
        if (rvfcHandle !== null) {
          try {
            ;(probeVideo as HTMLVideoElement & { cancelVideoFrameCallback?: (id: number) => void })
              .cancelVideoFrameCallback?.(rvfcHandle)
          } catch { /* ignore */ }
          rvfcHandle = null
        }
        try { probeVideo.pause() } catch { /* ignore */ }
        try { probeVideo.srcObject = null } catch { /* ignore */ }
        probeVideo = null
      }
      if (s.cleanupVideoProbe === cleanup) {
        s.cleanupVideoProbe = null
      }
    }
    s.cleanupVideoProbe = cleanup

    const confirmFrame = () => {
      if (settled) return
      if (!peerGuard.isStandbyGeneration(standbyGen) || standbySession !== s) {
        cleanup()
        return
      }
      cleanup()
      peerGuard.markStandbyFirstFrame(standbyGen)
      maybeCommitStandby(standbyGen)
    }

    const checkStatsReport = (report: RTCStatsReport | undefined | null): boolean => {
      if (!report || typeof report.forEach !== 'function') return false
      let decoded = false
      report.forEach((raw) => {
        const stat = raw as { type?: string; kind?: string; mediaType?: string; framesDecoded?: unknown }
        if (
          stat?.type === 'inbound-rtp'
          && (stat.kind === undefined || stat.kind === 'video' || stat.mediaType === 'video')
          && typeof stat.framesDecoded === 'number'
          && stat.framesDecoded > 0
        ) {
          decoded = true
        }
      })
      return decoded
    }

    const pollStats = async () => {
      if (settled || !peerGuard.isStandbyGeneration(standbyGen) || standbySession !== s) {
        cleanup()
        return
      }
      try {
        if (receiver && typeof receiver.getStats === 'function') {
          if (checkStatsReport(await receiver.getStats())) {
            confirmFrame()
            return
          }
        }
        if (typeof s.pc.getStats === 'function') {
          if (checkStatsReport(await s.pc.getStats())) {
            confirmFrame()
          }
        }
      } catch {
        /* stats may reject during teardown; retry on next poll */
      }
    }

    if (typeof document !== 'undefined' && typeof MediaStream === 'function') {
      try {
        const v = document.createElement('video')
        if (v && typeof v === 'object') {
          v.muted = true
          v.playsInline = true
          v.autoplay = true
          try { v.srcObject = new MediaStream([track]) } catch { /* minimal mock */ }
          probeVideo = v
          const rvfc = (v as HTMLVideoElement & {
            requestVideoFrameCallback?: (cb: () => void) => number
          }).requestVideoFrameCallback
          if (typeof rvfc === 'function') {
            rvfcHandle = rvfc.call(v, () => confirmFrame())
          }
          try {
            void v.play?.()?.catch?.(() => {})
          } catch { /* ignore */ }
        }
      } catch {
        /* DOM/MediaStream unavailable in unit test environment */
      }
    }

    pollTimer = setInterval(() => {
      void pollStats()
    }, 150)
    void pollStats()
  }

  function maybeCommitStandby(standbyGen: number): boolean {
    const s = standbySession
    if (!s || s.gen !== standbyGen) return false
    if (!peerGuard.canCommitStandby(standbyGen)) return false

    const swap = peerGuard.commitStandby()
    if (!swap) return false

    const oldPc = pc
    const oldChannels = { ...channels }
    const oldSessionId = swap.previousSessionId ?? sessionId.value

    standbySession = null
    standbyHandoverActive.value = false
    s.cleanupVideoProbe?.()
    s.cleanupVideoProbe = null
    activePeerGen.value = swap.activeGen
    sessionId.value = swap.activeSessionId
    pc = s.pc
    answerAcceptedForPc = s.pc
    remoteDescriptionSet = true
    pendingRemoteIce.length = 0
    ;(window as unknown as Record<string, unknown>).__meshharbor_remote_pc = s.pc

    if (s.probeWorker) {
      s.probeWorker.onmessage = null
      try { s.probeWorker.postMessage({ type: 'close' }) } catch { /* ignore */ }
      try { s.probeWorker.terminate() } catch { /* ignore */ }
      s.probeWorker = null
    }

    // Notify/abort any in-flight file transfers bound to the retiring `files` DC
    // BEFORE swapping `channels.files` so promises never strand and chunks never
    // split across channels without `files:begin`.
    const oldFilesCh = oldChannels.files
    activeFilesChannel = null
    if (oldFilesCh) {
      notifyFilesChannelClosed(oldFilesCh)
    }

    // Release any held keys/buttons on the retiring peer BEFORE swapping
    // DataChannel ownership onto the standby channels so neither the old
    // nor the new session can inherit stuck input state.
    activeReleaseHeldInputs?.()
    pendingReliableInput.length = 0
    hidOwners.clear()

    // Atomically flip DataChannel ownership onto the validated standby channels.
    channels.input = s.channels.input!
    channels.inputReliable = s.channels.inputReliable!
    channels.control = s.channels.control!
    channels.cursor = s.channels.cursor!
    channels.clipboard = s.channels.clipboard!
    channels.files = s.channels.files!
    if (s.channels.videoBytes) {
      channels.videoBytes = s.channels.videoBytes
    } else {
      delete channels.videoBytes
    }

    const perms = s.permissions
    filesGranted.value = s.filesGranted
    inputGranted.value = targetAllowsInput() && (perms === null || perms.includes('INPUT'))
    clipboardGranted.value = grantAllowsClipboard(perms)
    recordGranted.value = grantHoldsRecord(perms)
    recordRefused.value = s.recordRefused
    privacyGranted.value = grantHoldsPrivacy(perms)
    privacyRefused.value = s.privacyRefused
    featuresRefused.value = s.featuresRefused

    recording.detach()
    if (s.channels.record) {
      channels.record = s.channels.record
      recording.attach(channels.record as unknown as RecordChannel)
    } else {
      delete channels.record
    }

    const wasPrivacyOn = privacy.on.value
    if (s.channels.privacy) {
      channels.privacy = s.channels.privacy
      privacy.attach(channels.privacy as unknown as PrivacyChannel)
      if (channels.privacy.readyState === 'open') {
        ;(channels.privacy as unknown as PrivacyChannel).onopen?.()
        if (wasPrivacyOn) privacy.set(true)
      } else if (wasPrivacyOn) {
        const prevOnOpen = (channels.privacy as unknown as PrivacyChannel).onopen
        ;(channels.privacy as unknown as PrivacyChannel).onopen = () => {
          prevOnOpen?.()
          privacy.set(true)
        }
      }
    } else {
      delete channels.privacy
      privacy.detach()
    }

    attachInputChannelHandlers(channels.input, channels.inputReliable, swap.activeGen)

    activeFilesChannel = channels.files
    if (bindFilesChannel) bindFilesChannel(channels.files)
    if (!clipboardGranted.value) {
      dropClipboardChannel(channels)
    } else if (bindClipboardChannel) {
      bindClipboardChannel(channels.clipboard)
    }
    attachCursorChannelHandlers(channels.cursor, swap.activeGen)
    attachControlChannelHandlers(channels.control, s.pc, swap.activeGen)
    attachPrimaryPcListeners(s.pc, swap.activeGen)

    const liveWorker = sessionDcTransport === 'data-channel-hevc' ? hevcWorker : vp9_444Worker
    if (sessionDcTransport !== null && liveWorker && s.channels.videoBytes) {
      const committedDc = s.channels.videoBytes
      const recent = s.recentVideoChunks.splice(0)
      liveWorker.postMessage({
        type: 'reset-decoder',
        peerGen: swap.activeGen,
        chunkFraming: sessionChunkFraming,
        dcFec: sessionDcFec,
        losslessTiles: sessionLosslessTiles,
        frameTelemetry: sessionFrameTelemetry,
      })
      committedDc.onmessage = (ev) => {
        if (!peerGuard.acceptsGeneration(swap.activeGen) || channels.videoBytes !== committedDc) return
        if (!(ev.data instanceof ArrayBuffer)) return
        noteVideoDcDelivery()
        try {
          liveWorker.postMessage(
            {
              type: 'chunk',
              bytes: ev.data,
              sentAt: performance.timeOrigin + performance.now(),
              peerGen: swap.activeGen,
            },
            [ev.data],
          )
        } catch (err) {
          console.warn('[rc] standby handover worker post failed', err)
        }
      }
      for (const buf of recent) {
        try {
          liveWorker.postMessage(
            {
              type: 'chunk',
              bytes: buf,
              sentAt: performance.timeOrigin + performance.now(),
              peerGen: swap.activeGen,
            },
            [buf],
          )
        } catch { /* ignore */ }
      }
      pushClockOffset()
    } else if (sessionDcTransport === null && s.videoTrack) {
      if (webcodecsActive.value) stopWebCodecsPath()
      remoteStream.value = new MediaStream([s.videoTrack])
      hasMedia.value = true
    }
    if (remoteAudioStream.value) {
      for (const t of remoteAudioStream.value.getTracks()) {
        try { t.stop() } catch { /* ignore */ }
      }
      remoteAudioStream.value = null
    }
    if (s.audioTrack) {
      remoteAudioStream.value = new MediaStream([s.audioTrack])
    }

    if (channels.control.readyState === 'open') {
      sendQualityPreference()
      const dm = heldDisplayMatch.take()
      if (dm) sendDisplayMatch(dm.value)
      if (!shouldSuppressFitForDisplayMatch(Boolean(dm?.value))) {
        sendResolutionPreference()
      }
      sendPriorityPreference()
      sendFrameRatePreference()
      requestKeyframe()
    }

    workerDecodeStalled = false
    stallTicks = 0
    deadTicks = 0
    degraded.value = null
    recoveryLadder.reset()
    recoveryTier.value = 0

    // Detach and close old peer AFTER standby ownership has swapped cleanly.
    closePeerAndChannels(oldPc, oldChannels)
    if (oldSessionId && oldSessionId !== swap.activeSessionId && ws.status === 'connected') {
      try {
        ws.sendRaw({
          t: 'rc:terminate',
          session_id: oldSessionId,
          reason: 'standby_handover_complete',
        })
      } catch { /* ignore */ }
    }
    return true
  }

  function startStandbyHandover(): boolean {
    if (standbySession) return true
    if (
      phase.value !== 'connected'
      || !lastConnectArgs
      || externalMode
      || sharedMode
      || ws.status !== 'connected'
    ) {
      return false
    }
    const req = standbyRequestTemplate
      ? {
          ...standbyRequestTemplate,
        }
      : null
    const standbyAudio = req?.audioEnabled ?? (!sharedMode && audioEnabled.value)
    const standbyGen = peerGuard.beginStandby(null)
    let standbyPc: RTCPeerConnection
    try {
      standbyPc = new RTCPeerConnection({
        iceServers: lastIceServers as RTCIceServer[],
        bundlePolicy: 'max-bundle',
      })
    } catch {
      peerGuard.abortStandby(standbyGen)
      return false
    }

    standbyPc.addTransceiver('video', { direction: 'recvonly' })
    if (standbyAudio) {
      standbyPc.addTransceiver('audio', { direction: 'recvonly' })
    }

    const standbyChannels: Record<string, RTCDataChannel> = {
      input: standbyPc.createDataChannel('input', { ordered: false, maxRetransmits: 0 }),
      inputReliable: standbyPc.createDataChannel('input-reliable', { ordered: true }),
      control: standbyPc.createDataChannel('control', { ordered: true }),
      cursor: standbyPc.createDataChannel('cursor', { ordered: true }),
      clipboard: standbyPc.createDataChannel('clipboard', { ordered: true }),
      files: standbyPc.createDataChannel('files', { ordered: true }),
    }
    standbyChannels.clipboard.binaryType = 'arraybuffer'
    standbyChannels.files.binaryType = 'arraybuffer'

    const s: StandbyPeerState = {
      gen: standbyGen,
      sessionId: null,
      pc: standbyPc,
      channels: standbyChannels,
      probeWorker: null,
      pendingIce: [],
      localIce: [],
      remoteDescriptionSet: false,
      answerAccepted: false,
      offerSent: false,
      videoTrack: null,
      videoReceiver: null,
      cleanupVideoProbe: null,
      audioTrack: null,
      recentVideoChunks: [],
      permissions: null,
      filesGranted: false,
      recordRefused: null,
      privacyRefused: null,
      featuresRefused: {},
      peerAuthAsked: null,
    }
    standbySession = s
    standbyHandoverActive.value = true

    if (sessionDcTransport !== null) {
      let probeWorker: Worker | null = null
      try {
        const isHevc = sessionDcTransport === 'data-channel-hevc'
        probeWorker = isHevc
          ? new Worker(new URL('../workers/rc-hevc-worker.ts', import.meta.url), { type: 'module' })
          : new Worker(new URL('../workers/rc-vp9-444-worker.ts', import.meta.url), { type: 'module' })
        const synthetic = new OffscreenCanvas(2, 2)
        const probeVp9Chroma =
          req?.chromaOverride
          ?? (vp9Chroma.value === 'yuv420' || vp9Chroma.value === 'yuv444'
            ? vp9Chroma.value
            : agent?.value?.capabilities?.vp9_chroma)
        const probeCodec = isHevc
          ? (req?.hevcRextPick ? HEVC_REXT_CODEC_STRING : undefined)
          : req?.preferredTransport === 'data-channel-av1'
            ? AV1_CODEC_STRING
            : req?.preferredTransport === 'data-channel-h264'
              ? (req.h264DcCodec ?? H264_DC_CODEC_CANDIDATES[0])
              : probeVp9Chroma === 'yuv420'
                ? 'vp09.00.10.08'
                : undefined
        probeWorker.onmessage = (ev) => {
          const msg = ev.data as Record<string, unknown> | undefined
          if (!msg || typeof msg.type !== 'string') return
          if (!peerGuard.isStandbyGeneration(standbyGen)) return
          if (msg.type === 'first-frame') {
            peerGuard.markStandbyFirstFrame(standbyGen)
            maybeCommitStandby(standbyGen)
          } else if (
            msg.type === 'decoder-error'
            || msg.type === 'decoder-configure-error'
            || msg.type === 'decode-error'
          ) {
            abortStandbyHandover(standbyGen, 'standby_decoder_error')
          } else if (msg.type === 'request-keyframe' && standbyChannels.control?.readyState === 'open') {
            try { standbyChannels.control.send(JSON.stringify({ t: 'rc:keyframe' })) } catch { /* ignore */ }
          }
        }
        probeWorker.postMessage(
          {
            type: 'init-canvas',
            canvas: synthetic,
            surfaceGen: 0,
            codec: probeCodec,
            decodePref: storedDecodePref(),
            maxQueue: flowParams.maxQueue,
            chunkFraming: sessionChunkFraming,
            dcFec: sessionDcFec,
            losslessTiles: sessionLosslessTiles,
            frameTelemetry: sessionFrameTelemetry,
            peerGen: standbyGen,
          },
          [synthetic],
        )
        s.probeWorker = probeWorker
      } catch {
        if (probeWorker) {
          try { probeWorker.terminate() } catch { /* ignore */ }
        }
        abortStandbyHandover(standbyGen, 'standby_worker_failed')
        return false
      }

      const videoDc = standbyPc.createDataChannel(
        VP9_444_DC_LABEL,
        videoDcOptions(sessionChunkFraming, storedUnorderedVideo()),
      )
      videoDc.binaryType = 'arraybuffer'
      videoDc.onmessage = (ev) => {
        if (!peerGuard.isStandbyGeneration(standbyGen) || standbySession !== s) return
        if (!(ev.data instanceof ArrayBuffer)) return
        if (s.recentVideoChunks.length >= 32) s.recentVideoChunks.shift()
        s.recentVideoChunks.push(ev.data.slice(0))
        try {
          s.probeWorker?.postMessage(
            {
              type: 'chunk',
              bytes: ev.data,
              sentAt: performance.timeOrigin + performance.now(),
              peerGen: standbyGen,
            },
            [ev.data],
          )
        } catch { /* ignore */ }
      }
      standbyChannels.videoBytes = videoDc
    }

    standbyPc.ontrack = (ev) => {
      if (!peerGuard.isStandbyGeneration(standbyGen) || standbySession !== s) return
      if (ev.track.kind === 'audio') {
        s.audioTrack = ev.track
        return
      }
      s.videoTrack = ev.track
      s.videoReceiver = ev.receiver ?? null
      if (sessionDcTransport === null) {
        startStandbyRtpFrameProbe(s, standbyGen, ev.track, ev.receiver ?? null)
      }
    }

    standbyPc.onicecandidate = (ev) => {
      if (!peerGuard.isStandbyGeneration(standbyGen) || standbySession !== s) return
      if (!ev.candidate) return
      const cand = ev.candidate.toJSON()
      if (!s.offerSent || !s.sessionId) {
        s.localIce.push(cand)
        return
      }
      ws.sendRaw({ t: 'rc:ice', session_id: s.sessionId, candidate: cand })
    }

    standbyPc.onconnectionstatechange = () => {
      if (!peerGuard.isStandbyGeneration(standbyGen) || standbySession !== s) return
      const state = standbyPc.connectionState
      if (state === 'connected') {
        peerGuard.markStandbyIceConnected(standbyGen)
        maybeCommitStandby(standbyGen)
      } else if (state === 'failed' || state === 'closed') {
        abortStandbyHandover(standbyGen, 'standby_pc_failed')
      }
    }

    const reqPayload: Record<string, unknown> = {
      t: 'rc:session.request',
      agent_id: req?.agentId ?? lastConnectArgs.agentId,
      permissions: req?.permissions ?? lastConnectArgs.permissions,
      browser_caps: req?.browserCaps ? [...req.browserCaps] : [],
      standby: true,
    }
    if (sessionId.value && /^[0-9a-f]{24}$/.test(sessionId.value)) {
      reqPayload.continues_from = sessionId.value
    }
    if (sessionLocalRelay && !externalMode && !sharedMode) {
      reqPayload.local_relay = sessionLocalRelay
    }
    if (
      !externalMode &&
      !silentMonitor &&
      isRcInitialResolutionOptEnabled() &&
      !shouldSuppressFitForDisplayMatch()
    ) {
      const initRes = initialResolutionWireField(resolution.value)
      if (initRes) reqPayload.initial_resolution = initRes
    }
    if (req?.preferredTransport) {
      reqPayload.preferred_transport = req.preferredTransport
      if (req.preferredTransport === 'data-channel-vp9-444') {
        if (req.chromaOverride) reqPayload.chroma_pref = req.chromaOverride
        else if (vp9Chroma.value !== 'auto') reqPayload.chroma_pref = vp9Chroma.value
      } else if (req.preferredTransport === 'data-channel-hevc' && req.hevcRextPick) {
        reqPayload.chroma_pref = 'yuv444'
      } else if (req.preferredTransport === 'data-channel-h264' && req.h264_444Pick) {
        reqPayload.chroma_pref = 'yuv444'
      }
      if (sessionChunkFraming) reqPayload.chunk_framing = true
    }
    Object.assign(reqPayload, audioRequestFields(standbyAudio))
    ws.sendRaw(reqPayload)
    return true
  }

  function handleStandbySessionCreated(msg: any): boolean {
    const s = standbySession
    if (!s || phase.value !== 'connected') return false
    const sid = typeof msg?.session_id === 'string' ? msg.session_id : ''
    if (!sid || sid === sessionId.value) return false
    if (s.sessionId) {
      return sid === s.sessionId
    }
    if (lastConnectArgs?.agentId && msg.agent_id && msg.agent_id !== lastConnectArgs.agentId) {
      return false
    }
    s.sessionId = sid
    const perms = typeof msg.permissions === 'string' ? msg.permissions : null
    s.permissions = perms
    s.filesGranted = msg.agent_id === lastConnectArgs?.agentId && grantHoldsFiles(perms)
    s.recordRefused = typeof msg.record_refused === 'string' ? msg.record_refused : null
    s.privacyRefused = typeof msg.privacy_refused === 'string' ? msg.privacy_refused : null
    s.featuresRefused = parseFeaturesRefused(msg.features_refused)
    openRecordChannel(s.pc, s.channels, perms)
    openPrivacyChannel(s.pc, s.channels, perms)
    peerGuard.bindStandbySession(s.gen, sid)
    return true
  }

  function handleStandbyReady(msg: any): boolean {
    const s = standbySession
    if (!s || !s.sessionId || msg?.session_id !== s.sessionId) return false
    const readySid = s.sessionId
    const standbyGen = s.gen
    void (async () => {
      try {
        const offer = await s.pc.createOffer()
        if (!peerGuard.isStandbyGeneration(standbyGen) || standbySession !== s) return
        await s.pc.setLocalDescription(offer)
        if (!peerGuard.isStandbyGeneration(standbyGen) || standbySession !== s) return
        const offerFrame: Record<string, unknown> = {
          t: 'rc:sdp.offer',
          session_id: readySid,
          sdp: offer.sdp,
        }
        const fp = peerAuthPlan ? singleFingerprint(offer.sdp ?? '') : null
        if (peerAuthPlan && fp !== null) {
          const nonce = newPeerAuthNonce()
          s.peerAuthAsked = { ...peerAuthPlan, sessionId: readySid, nonce, offerFingerprint: fp }
          offerFrame.peer_auth = await offerAsk({
            nonce,
            sessionId: readySid,
            agentId: peerAuthPlan.agentId,
            userId: peerAuthPlan.userId,
            offerFingerprint: fp,
            pair: peerAuthKey ? await withinMs(peerAuthKey, 1500) : null,
          })
        }
        if (!peerGuard.isStandbyGeneration(standbyGen) || standbySession !== s) return
        ws.sendRaw(offerFrame)
        s.offerSent = true
        for (const cand of s.localIce.splice(0)) {
          ws.sendRaw({ t: 'rc:ice', session_id: readySid, candidate: cand })
        }
      } catch {
        abortStandbyHandover(standbyGen, 'standby_offer_failed')
      }
    })()
    return true
  }

  function handleStandbySdpAnswer(msg: any): boolean {
    const s = standbySession
    if (!s || !s.sessionId || msg?.session_id !== s.sessionId) return false
    if (s.answerAccepted) return true
    s.answerAccepted = true
    const standbyGen = s.gen
    void (async () => {
      try {
        if (s.peerAuthAsked) {
          const asked = s.peerAuthAsked
          s.peerAuthAsked = null
          const pins = peerAuthPins()
          const pinned = pins.get(asked.userId, asked.agentId)
          const verdict = await judgePeerAuth({
            asked,
            sessionId: asked.sessionId,
            agentId: asked.agentId,
            userId: asked.userId,
            answerFingerprint: singleFingerprint(String(msg.sdp ?? '')),
            answerPeerAuth: msg.peer_auth,
            pinned,
          })
          if (!peerGuard.isStandbyGeneration(standbyGen) || standbySession !== s) return
          if (applyPeerAuthVerdict(verdict, pins, asked.userId, asked.agentId) === 'refuse') {
            abortStandbyHandover(standbyGen, 'standby_peer_auth_refused')
            return
          }
        }
        await s.pc.setRemoteDescription({ type: 'answer', sdp: msg.sdp })
        if (!peerGuard.isStandbyGeneration(standbyGen) || standbySession !== s) return
        s.remoteDescriptionSet = true
        for (const cand of s.pendingIce.splice(0)) {
          try { await s.pc.addIceCandidate(cand) } catch { /* ignore stale candidate */ }
        }
      } catch {
        abortStandbyHandover(standbyGen, 'standby_answer_failed')
      }
    })()
    return true
  }

  function handleStandbyIce(msg: any): boolean {
    const s = standbySession
    if (!s || !s.sessionId || msg?.session_id !== s.sessionId) return false
    if (!msg.candidate) return true
    const init = msg.candidate as RTCIceCandidateInit
    if (!s.remoteDescriptionSet) {
      s.pendingIce.push(init)
      return true
    }
    void s.pc.addIceCandidate(init).catch(() => { /* ignore stale candidate */ })
    return true
  }

  function handleStandbyEndOrError(msg: any): boolean {
    const s = standbySession
    if (!s || !s.sessionId || msg?.session_id !== s.sessionId) return false
    abortStandbyHandover(s.gen, 'signaling_error')
    return true
  }

  function installRcHandlers() {
    removeRcHandlers() // idempotent re-install (reconnect path)
    const on = (t: string, h: (msg: any) => void) => {
      rcUnsubs.push(ws.onRcMessage(t, h))
    }
    on('rc:session.created', (msg) => {
      if (handleStandbySessionCreated(msg)) return
      // Only accept while we actually have a request in flight — a
      // late/stale create must not resurrect an abandoned attempt.
      // (2026-08-05 winhost-a wedge) ...but don't LEAK a rejected create:
      // the server holds a live session pinned to the agent until someone
      // terminates it (previously it survived until the next request's
      // orphan reap or the consent timeout).
      // #1045 — a create for the session we're ALREADY tracking is not a
      // ghost: it's the server re-affirming our live session (the coalesce
      // echo, where a duplicate request on this same socket is answered with
      // our existing id). Terminating on it would kill the session we're in.
      // #1631 — and while `requesting`, a create for ANOTHER agent is not
      // ours either (A's late create landing while B's request is in
      // flight). The decision table is `sessionCreatedAction`.
      const action = sessionCreatedAction(
        phase.value,
        msg,
        sessionId.value,
        lastConnectArgs?.agentId ?? null,
        externalMode,
      )
      if (action === 'ignore') return
      if (action === 'terminate') {
        console.warn(
          '[rc] rc:session.created',
          phase.value === 'requesting'
            ? `for agent ${String(msg.agent_id)} while requesting ${lastConnectArgs?.agentId}`
            : `outside an active request (phase ${phase.value})`,
          '- releasing the ghost session',
        )
        if (typeof msg.session_id === 'string' && msg.session_id) {
          ws.sendRaw({
            t: 'rc:terminate',
            session_id: msg.session_id,
            reason: 'controller_hangup',
          })
        }
        return
      }
      requestSent = false
      sessionId.value = msg.session_id
      if (peerGuard.activeGen > 0) {
        peerGuard.bindPrimarySession(peerGuard.activeGen, msg.session_id)
      }
      // FR-130 — the server calls this session resumable (`resume_secs`): it
      // may be held. The request is answered, so nothing is left to replace.
      hold.arm(msg.session_id, holdWindowFor(msg.resume_secs, externalMode || sharedMode))
      replacesId = null
      // Multi-user P3: the server reports the EFFECTIVE grant, which the
      // single-INPUT-holder rule may have narrowed (another live session
      // already drives this host). Absent from pre-P3 servers = treat as
      // as-requested. `inputGranted=false` suppresses the input senders so
      // we never stream events the agent drops anyway.
      const perms = typeof msg.permissions === 'string' ? msg.permissions : null
      filesGranted.value = msg.agent_id === lastConnectArgs?.agentId && grantHoldsFiles(perms)
      inputGranted.value = targetAllowsInput() && (perms === null || perms.includes('INPUT'))
      recordGranted.value = grantHoldsRecord(perms)
      recordRefused.value = typeof msg.record_refused === 'string' ? msg.record_refused : null
      // FR-85 P3c — the grant is known only now, so the `record` channel is
      // opened only now (see `openRecordChannel` for why never in connect()).
      const recordChannel = openRecordChannel(pc, channels, perms)
      if (recordChannel) recording.attach(recordChannel as unknown as RecordChannel)
      // FR-99 P1c — the same for privacy mode: the grant, the server's reason
      // when it stripped the bit, and the channel only on a grant holding it.
      privacyGranted.value = grantHoldsPrivacy(perms)
      privacyRefused.value = typeof msg.privacy_refused === 'string' ? msg.privacy_refused : null
      // FR-101 P2c — and what the session policy refused, each with why.
      featuresRefused.value = parseFeaturesRefused(msg.features_refused)
      const privacyChannel = openPrivacyChannel(pc, channels, perms)
      if (privacyChannel) privacy.attach(privacyChannel as unknown as PrivacyChannel)
      if (!inputGranted.value) {
        console.info(
          '[rc] session is VIEW-EFFECTIVE: another session already holds input on this host',
        )
      }
      clipboardGranted.value = grantAllowsClipboard(perms)
      if (!clipboardGranted.value && dropClipboardChannel(channels)) {
        console.info('[rc] no CLIPBOARD in the grant: the clipboard channel is closed')
      }
      markConnect('session_created')
      // FR-34 — a fresh attempt starts un-locked-known; the agent tells us
      // via rc:consent.pending if the host is locked.
      hostLocked.value = false
      desktopNote.value = null
      phase.value = 'awaiting_consent'
      // Consent is human-paced on Prompt-mode devices; the SERVER owns
      // that timeout (consent_timeout). Ours only covers requesting/
      // negotiating.
      clearSignalingTimeout()
    })
    // FR-34 — the agent reports the host is LOCKED while this prompt is
    // pending, so the on-host panel is on the invisible secure desktop and
    // someone must unlock the machine to see + approve it. Advisory: it
    // never gates the flow (unlock + approve resolves it, 5-min window),
    // it only turns the wait into an instruction. Reuses `hostLocked` (the
    // same flag the connected session sets from rc:host_locked).
    on('rc:consent.pending', (msg) => {
      if (
        phase.value === 'awaiting_consent' &&
        msg.session_id === sessionId.value &&
        msg.host_locked === true
      ) {
        hostLocked.value = true
      }
    })
    // FR-52 P4e — the server refused the external session ask itself: the
    // login was already spent or expired, the device went away or is busy, or
    // an org gate closed since the login. It answers `rc:extauth.result`, not
    // `rc:error`, and nothing follows — so this is the end of the attempt.
    on('rc:extauth.result', (msg) => {
      if (!externalMode || phase.value !== 'requesting' || !externalAuth) return
      if (msg.attempt_id != null && msg.attempt_id !== externalAuth.attemptId) return
      if (msg.refused === undefined || msg.refused === null) return
      // FR-115 P3b — the slot count's refusal carries the server's own words
      // (who holds the slot, on which device); every other reason does not.
      failWith(
        msg.refused === 'session_limit' && typeof msg.message === 'string' && msg.message
          ? msg.message
          : friendlyExtauthRefusal(msg.refused, msg.retry_after_secs),
        msg.refused === 'session_limit' ? 'org_session_limit' : 'external_session_ended',
      )
    })
    on('rc:ready', async (msg) => {
      if (handleStandbyReady(msg)) return
      // (2026-08-05 winhost-a wedge) NEVER drop rc:ready silently: the server
      // is now in Negotiating and sends nothing further, so a dropped Ready
      // used to park the UI in 'awaiting_consent' forever. Stale-session
      // Readys are ignored; a Ready whose PeerConnection lost a race
      // against teardown re-enters through the ladder.
      const action = readyRecoveryAction(
        sessionGateAllows(msg.session_id, sessionId.value),
        !!pc,
        !!lastConnectArgs,
      )
      if (action === 'ignore') {
        console.warn('[rc] rc:ready for a stale session - ignoring', msg.session_id)
        return
      }
      if (action === 'reschedule') {
        console.warn('[rc] rc:ready arrived with no PeerConnection - retrying the attempt')
        scheduleReconnect()
        return
      }
      if (action === 'fail') {
        failWith('session setup raced teardown', 'session_setup_raced_teardown')
        return
      }
      const livePc = pc
      if (!livePc) return // unreachable: 'proceed' implies pc exists (TS narrowing only)
      const readySid = typeof msg.session_id === 'string' ? msg.session_id : sessionId.value
      // FR-121 — under zones, the local agent's relay joins the servers
      // before the offer; a probe still running gets a short wait here (never
      // before the request), and what it finds rides the offer.
      sessionZoneRoute = typeof msg.zone_route === 'string' ? msg.zone_route : null
      if (sessionZoneRoute && !sessionLocalRelay && sessionLocalRelayProbe) {
        const found = await Promise.race([
          sessionLocalRelayProbe,
          new Promise<null>((resolve) => setTimeout(() => resolve(null), 600)),
        ])
        if (found && !sessionLocalRelay) sessionLocalRelay = found
        if (!pc || pc !== livePc || sessionId.value !== readySid) return
      }
      if (zoneRoutePlan(sessionZoneRoute, sessionLocalRelay) === 'add_local_relay' && sessionLocalRelay) {
        const local = localRelayIceServer(sessionLocalRelay)
        if (!lastIceServers.some((s) => JSON.stringify(s.urls) === JSON.stringify(local.urls))) {
          const servers = [local, ...lastIceServers]
          try {
            livePc.setConfiguration?.({
              iceServers: servers as RTCIceServer[],
              bundlePolicy: 'max-bundle',
            })
            lastIceServers = servers
          } catch (e) {
            console.warn('[rc] zone route: could not add the local relay', e)
          }
        }
        console.info('[rc] zone route', sessionZoneRoute, 'via local agent', sessionLocalRelay.overlay_ip)
      }
      markConnect('ready')
      phase.value = 'negotiating'
      // Stop the shorter 'requesting' timer while SDP creation + optional
      // peer-auth key loading run; the full `RC_SIGNALING_TIMEOUT_MS` budget
      // starts once `offer_sent` actually leaves the browser.
      clearSignalingTimeout()
      localIceOutbox.reset()
      try {
        const offer = await livePc.createOffer()
        if (!pc || pc !== livePc || sessionId.value !== readySid) return
        await livePc.setLocalDescription(offer)
        if (!pc || pc !== livePc || sessionId.value !== readySid) return
        const offerFrame: Record<string, unknown> = {
          t: 'rc:sdp.offer',
          session_id: msg.session_id,
          sdp: offer.sdp,
        }
        // FR-121 — a descriptor found after the request rides the offer.
        if (sessionLocalRelay && !requestCarriedLocalRelay && !externalMode && !sharedMode) {
          offerFrame.local_relay = sessionLocalRelay
        }
        // FR-52 P4e — an external session's offer is SEALED: a MAC over this
        // browser's DTLS certificate, under the key only this page and the
        // device hold. The device refuses an external offer without it.
        if (externalMode) {
          if (!externalAuth) throw new Error(EXTERNAL_LOGIN_GONE)
          offerFrame.extauth_mac = await transportMac(
            externalAuth.appKey,
            'offer',
            sdpFingerprint(offer.sdp ?? ''),
          )
        }
        // FR-100 P2a — an in-org session asks the device to SIGN its answer:
        // a fresh nonce rides the offer, and what was asked is kept to judge
        // the answer by. An offer naming no single certificate asks nothing;
        // the device could not sign against it either.
        peerAuthAsked = null
        peerAuth.value = null
        if (!peerAuthPlan && lastConnectArgs?.agentId) {
          peerAuthPlan = planPeerAuth(lastConnectArgs.agentId)
          if (peerAuthPlan && !peerAuthKey) {
            peerAuthKey = controllerKeyFor(peerAuthPlan.userId, indexedDbKeyBackend())
          }
        }
        const askedSid = typeof msg.session_id === 'string' ? msg.session_id : sessionId.value
        const offerFingerprint = peerAuthPlan ? singleFingerprint(offer.sdp ?? '') : null
        if (peerAuthPlan && askedSid && offerFingerprint !== null) {
          const nonce = newPeerAuthNonce()
          peerAuthAsked = { ...peerAuthPlan, sessionId: askedSid, nonce, offerFingerprint }
          // FR-100 P2b — and this browser signs the offer with its own key,
          // for the device to judge (P1c). A key store that hangs past 1.5 s
          // is not waited for: the offer then only asks.
          offerFrame.peer_auth = await offerAsk({
            nonce,
            sessionId: askedSid,
            agentId: peerAuthPlan.agentId,
            userId: peerAuthPlan.userId,
            offerFingerprint,
            pair: peerAuthKey ? await withinMs(peerAuthKey, 1500) : null,
          })
        }
        if (!pc || pc !== livePc || sessionId.value !== readySid) {
          return
        }
        ws.sendRaw(offerFrame)
        localIceOutbox.markOfferSentAndFlush(askedSid || sessionId.value)
        markConnect('offer_sent')
        armSignalingTimeout()
      } catch (e) {
        if (!pc || pc !== livePc || sessionId.value !== readySid) return
        localIceOutbox.reset()
        const msgText = (e as Error).message || 'createOffer failed'
        failWith(
          msgText,
          msgText === EXTERNAL_LOGIN_GONE ? 'external_login_gone' : 'create_offer_failed',
        )
      }
    })
    on('rc:sdp.answer', async (msg) => {
      if (handleStandbySdpAnswer(msg)) return
      if (!pc) return
      if (!sessionGateAllows(msg.session_id, sessionId.value)) return
      // Accept at most ONE answer per PeerConnection/offer so an overlapping
      // second answer can never bypass in-flight peer authentication!
      if (answerAcceptedForPc === pc) return
      answerAcceptedForPc = pc
      // The peer this answer is for. Checking the answer awaits, and a
      // teardown (or a whole new attempt) can land meanwhile: an answer is
      // applied only to the peer that made the offer it answers.
      const answerPc = pc
      const answerSid = sessionId.value
      markConnect('answer')
      try {
        // FR-52 P4e — an external session's answer must carry the DEVICE's
        // seal over its own DTLS certificate, checked BEFORE the description
        // is applied: once applied, DTLS would pin whatever certificate the
        // answer named, and an answer that cannot prove the login's key may
        // have been written by whoever relays the signalling. No seal, no
        // session — and the server is told, so the device's slot frees.
        if (externalMode) {
          const sealed =
            externalAuth !== null &&
            typeof msg.extauth_mac === 'string' &&
            (await verifyTransportMac(
              externalAuth.appKey,
              'answer',
              sdpFingerprint(String(msg.sdp ?? '')),
              msg.extauth_mac,
            ))
          if (pc !== answerPc || sessionId.value !== answerSid) return
          if (!sealed) {
            if (answerSid) {
              ws.sendRaw({
                t: 'rc:terminate',
                session_id: answerSid,
                reason: 'controller_hangup',
              })
            }
            failWith(EXTERNAL_ANSWER_UNSEALED, 'external_answer_unsealed')
            return
          }
        }
        // FR-100 P2a — when this page asked the device to sign its answer,
        // judge the signature BEFORE the description is applied, as the
        // external check above does: the key this browser pinned for the
        // device, signing over THIS session, is what makes the answer the
        // device's. A first key is pinned; another key, or a signature that
        // does not verify, ends the attempt here. Unsigned proceeds, and says
        // so: a pod from before the field existed drops it mid-roll.
        if (peerAuthAsked) {
          const asked = peerAuthAsked
          peerAuthAsked = null
          const pins = peerAuthPins()
          const pinned = pins.get(asked.userId, asked.agentId)
          const verdict = await judgePeerAuth({
            asked,
            sessionId: asked.sessionId,
            agentId: asked.agentId,
            userId: asked.userId,
            answerFingerprint: singleFingerprint(String(msg.sdp ?? '')),
            answerPeerAuth: msg.peer_auth,
            pinned,
          })
          const signedBy = 'key' in verdict ? verdict.key : null
          const judged: PeerAuthJudgement = {
            verdict,
            userId: asked.userId,
            agentId: asked.agentId,
            fingerprint: signedBy ? await peerAuthFingerprint(signedBy) : null,
            pinnedFingerprint: pinned ? await peerAuthFingerprint(pinned) : null,
          }
          if (pc !== answerPc || sessionId.value !== answerSid) return // torn down while the signature was checked
          peerAuth.value = judged
          if (applyPeerAuthVerdict(verdict, pins, asked.userId, asked.agentId) === 'refuse') {
            console.warn('[rc] peer-auth: the device answer was refused:', verdict.kind)
            if (answerSid) {
              ws.sendRaw({
                t: 'rc:terminate',
                session_id: answerSid,
                reason: 'controller_hangup',
              })
            }
            failWith(
              verdict.kind === 'key-changed'
                ? peerAuthKeyChangedMessage(judged.pinnedFingerprint, judged.fingerprint)
                : PEER_AUTH_BAD_SIGNATURE,
              verdict.kind === 'key-changed' ? 'peer_auth_key_changed' : 'peer_auth_bad_signature',
            )
            return
          }
        }
        // Torn down while the seal or the signature was being checked.
        if (!pc || pc !== answerPc || sessionId.value !== answerSid) return
        await pc.setRemoteDescription({ type: 'answer', sdp: msg.sdp })
        if (!pc || pc !== answerPc || sessionId.value !== answerSid) return
        remoteDescriptionSet = true
        // Flush any ICE that arrived early.
        const queuedIce = pendingRemoteIce.splice(0)
        for (const c of queuedIce) {
          if (!pc || pc !== answerPc || sessionId.value !== answerSid) return
          try {
            await pc.addIceCandidate(c)
          } catch {
            /* tolerate stale candidates */
          }
        }
      } catch (e) {
        if (pc !== answerPc || sessionId.value !== answerSid) return
        failWith((e as Error).message || 'setRemoteDescription failed', 'set_remote_description_failed')
      }
    })
    on('rc:ice', async (msg) => {
      if (handleStandbyIce(msg)) return
      if (!pc || !msg.candidate) return
      if (!sessionGateAllows(msg.session_id, sessionId.value)) return
      const init = msg.candidate as RTCIceCandidateInit
      if (!remoteDescriptionSet) {
        pendingRemoteIce.push(init)
        return
      }
      try {
        await pc.addIceCandidate(init)
      } catch {
        /* ignore — happens on stale candidates during teardown */
      }
    })
    on('rc:file.child.reserved', (msg) => {
      if (!sessionGateAllows(msg.session_id, sessionId.value)) return
      const transferId = typeof msg.transfer_id === 'string' ? msg.transfer_id : ''
      const childId = typeof msg.child_id === 'string' ? msg.child_id : ''
      if (!transferId || !childId) return
      const queue = pendingChildReserve.get(transferId)
      const waiter = queue?.shift()
      if (waiter) {
        clearTimeout(waiter.timer)
        if (queue && queue.length === 0) pendingChildReserve.delete(transferId)
        waiter.resolve(childId)
      }
    })
    on('rc:file.sdp.answer', async (msg) => {
      if (!sessionGateAllows(msg.session_id, sessionId.value)) return
      const childId = typeof msg.child_id === 'string' ? msg.child_id : ''
      const child = activeChildPeers.get(childId)
      if (!child || typeof msg.sdp !== 'string') return
      try {
        await child.pc.setRemoteDescription({ type: 'answer', sdp: msg.sdp })
        child.remoteDescriptionSet = true
        for (const c of child.pendingIce) {
          try {
            await child.pc.addIceCandidate(c)
          } catch {
            /* ignore stale candidate */
          }
        }
        child.pendingIce.length = 0
      } catch (e) {
        child.reject(e instanceof Error ? e : new Error(String(e)))
      }
    })
    on('rc:file.ice', async (msg) => {
      if (!sessionGateAllows(msg.session_id, sessionId.value)) return
      const childId = typeof msg.child_id === 'string' ? msg.child_id : ''
      const child = activeChildPeers.get(childId)
      if (!child || !msg.candidate) return
      const init = msg.candidate as RTCIceCandidateInit
      if (!child.remoteDescriptionSet) {
        child.pendingIce.push(init)
        return
      }
      try {
        await child.pc.addIceCandidate(init)
      } catch {
        /* ignore stale candidate */
      }
    })
    on('rc:file.child.revoke', (msg) => {
      if (!sessionGateAllows(msg.session_id, sessionId.value)) return
      fileChildRevoked.value = true
      const reason = typeof msg.reason === 'string' && msg.reason ? msg.reason : 'policy_changed'
      closeAllFileChildren(`file child capability revoked (${reason})`)
    })
    // FR-130 — the device's control socket dropped and the server keeps the
    // session: hold it, and ask for it back once a second until the device
    // has claimed it. An older viewer ignores this and redials as today.
    on('rc:session.detached', (msg) => {
      if (phase.value !== 'connected') return
      if (typeof msg.session_id !== 'string' || msg.session_id !== sessionId.value) return
      hold.detached(msg.session_id, msg.resume_by)
    })
    // FR-130 — the claim was accepted: the session goes on as it was.
    on('rc:session.resumed', (msg) => {
      if (typeof msg.session_id !== 'string' || msg.session_id !== sessionId.value) return
      const s = hold.resumed(msg.session_id)
      if (s) {
        if (rehomeStreak > 0) {
          rehomeStreak = 0
          notice.value = null
        }
        onHoldEnd(s)
      }
    })
    on('rc:terminate', (msg) => {
      if (handleStandbyEndOrError(msg)) return
      // While the ladder timer is pending every terminate refers to a
      // session we already abandoned — ignore.
      if (phase.value === 'reconnecting') return
      if (!sessionGateAllows(msg.session_id, sessionId.value)) return
      // FR-130 — the device's `rc:ended` may have said this end first.
      if (!claimEnd(typeof msg.session_id === 'string' && msg.session_id ? msg.session_id : sessionId.value)) return
      // FR-130 — a held session's end, the answer to a rejoin included: the
      // hold's record says why, and the rest is today's.
      endHold(typeof msg.reason === 'string' ? msg.reason : 'terminate')
      // Involuntary endings (agent WS displacement — the classic
      // "host joined a VPN" symptom — or a transient agent error)
      // auto-re-create the session instead of dumping the operator
      // to a dead viewer. Deliberate endings stay terminal. And a session
      // this page already failed keeps its error (`terminateAction`).
      const action = terminateAction({
        phase: phase.value,
        retryable: isRetryableTerminateReason(msg.reason, msg.limit),
        canReplay: !!lastConnectArgs,
      })
      if (action === 'keep-error') return
      if (action === 'reconnect') {
        if (msg.reason === 'agent_disconnect') {
          noteRestartContinuity(
            sessionId.value,
            msg.limit === 'restart' ? { etaMs: 5_000, toVersion: null } : undefined,
          )
        }
        console.info('[rc] session ended (', msg.reason, ') — auto-reconnecting')
        // Server already ended the session — don't send a redundant
        // terminate for it.
        scheduleReconnect({ notifyServer: false })
        return
      }
      clearRestartContinuity()
      phase.value = 'closed'
      if (endedByHost(msg.reason)) {
        // FR-27 P10 - the person at the device ended it. Said as such (the
        // view renders `endedBy`), never as an error, and never retried on
        // its own: teardown() below closes the channels with the phase
        // already 'closed', so the control DC's onclose (the fast reconnect
        // path) stays quiet, and the ladder is left with nothing to replay.
        // Reconnect is the operator's explicit act from here, through
        // consent like any new session.
        console.info('[rc] session ended by the person at the device - not reconnecting')
        endedBy.value = 'host'
        cancelReconnect()
        lastConnectArgs = null
      }
      if (msg.limit === 'target_session_ended') {
        cancelReconnect()
        lastConnectArgs = null
        errorCode.value = 'target_session_ended'
        teardown()
        return
      }
      if (msg.reason) {
        // FR-27 - a non-nominal end gets a sentence, not the enum name. The
        // mapping returns null for every nominal reason, so the set of
        // reasons that surface is the set that has something to say.
        const friendly = friendlyEndReason(msg.reason, msg.limit)
        if (friendly) {
          error.value = friendly
          errorCode.value =
            msg.reason === 'error' && msg.limit === 'no_common_codec'
              ? 'no_common_codec'
              : String(msg.reason)
        }
      }
      teardown()
    })
    on('rc:error', (msg) => {
      if (handleStandbyEndOrError(msg)) return
      // PR-1 rehome: handled BEFORE the reconnecting-guard below. A
      // mid-ladder `agent_on_other_pod` is the live signal that our
      // socket keys to the wrong pod, not stale fallout from an
      // abandoned session. Server prose may name pod internals, so
      // diagnostics stay in the console, never in the UI.
      if (msg.code === 'agent_on_other_pod') {
        if (!sessionGateAllows(msg.session_id, sessionId.value)) return
        // A rejoin redirect names its held session. Discard a late reply
        // after resume, and keep unscoped creation errors out of a hold.
        const held = hold.heldSession()
        if ((msg.session_id || null) !== held) return
        attemptErrorCode = msg.code
        if (!lastConnectArgs) {
          failWith(friendlyRcError(msg.code, msg.message), msg.code)
          return
        }
        rehomeStreak += 1
        if (rehomeRetryDecision(rehomeStreak) === 'redial_retry') {
          const expected = expectedOrgTid(lastConnectArgs.orgId, location.pathname)
          if (expected) ws.setTenantAffinity(expected)
          console.info(
            `[rc] device homed on another pod; re-keying the socket and retrying (${rehomeStreak}/${RC_REHOME_MAX_REDIALS})`,
            msg.message,
          )
          notice.value = "Rerouting to your device's server..."
          ws.forceRedial()
        } else {
          // The dial key evidently is not the problem (a parked agent
          // still converging server-side). Stop cycling the socket but
          // keep the infinite ladder (rc.23: no terminal) with honest
          // copy in place of raw server prose.
          console.warn(
            `[rc] still cross-pod after ${RC_REHOME_MAX_REDIALS} redials; riding the ladder`,
            msg.message,
          )
          notice.value = 'Still reaching your device through the cluster. Retrying automatically...'
        }
        // The socket's status watcher rejoins the same session. Leave the
        // peer alive and keep the original hold deadline even at the cap.
        if (held) return
        scheduleReconnect({ notifyServer: false })
        return
      }
      // FR-121 — the hub saw this browser's public address dropped by the
      // zones with nothing public let through: it is on no mesh node, and the
      // device is in another zone. An ADVISORY, said at once rather than
      // after ICE's 15 s timeout and a redial; the attempt goes on (a LAN
      // path the zones cannot see may still connect, and clears this).
      if (msg.code === 'zone_requires_mesh_controller') {
        if (!sessionGateAllows(msg.session_id, sessionId.value)) return
        console.warn('[rc] this device is in another network zone and this browser reaches no MeshHarbor of its own')
        notice.value = ZONE_REQUIRES_MESH_CONTROLLER
        void localNetworkPermission().then((p) => {
          if ((p === 'denied' || p === 'prompt') && notice.value === ZONE_REQUIRES_MESH_CONTROLLER) {
            notice.value = ZONE_NEEDS_LOCAL_ACCESS
          }
        })
        return
      }
      // Ladder pending → errors are stale fallout from the abandoned
      // session (e.g. session_not_found for our own hangup). Ignore.
      if (phase.value === 'reconnecting') return
      if (!sessionGateAllows(msg.session_id, sessionId.value)) return
      // FR-130 — while a session is held, the page sends nothing but its
      // rejoins, so an error now is the server refusing one: it will not
      // resume this session. Redial, naming what the redial replaces, rather
      // than fail a session whose pixels may still flow.
      if (hold.holding()) {
        const code = typeof msg.code === 'string' ? msg.code : 'unknown'
        console.warn('[rc] FR-130: rc:error (', code, ') while the session is held - redialing')
        endHold(code)
        scheduleReconnect({ notifyServer: false })
        return
      }
      // #2251 - and once the server has ENDED this session, an error scoped to
      // it is fallout of frames in flight, never news: the end said why.
      if (isFalloutOfEndedSession(phase.value, msg.session_id, sessionId.value)) {
        console.info('[rc] rc:error (', msg.code, ') for a session already ended - ignoring')
        return
      }
      // #1045 — while `awaiting_consent` the SERVER owns the timeout and a
      // human is at the host prompt. An un-scoped transient here (an
      // agent_offline bounced by our own hangup for a PRIOR session while the
      // agent WS flaps) must NOT fire the reconnect ladder: that re-sends the
      // request on this same socket and, on a multi-viewer agent, spawns a
      // SECOND session — a second host prompt on a second surface (native busy
      // => companion). A genuine agent drop during consent arrives as a SCOPED
      // rc:terminate, handled above; ignore the un-scoped noise.
      if (!msg.session_id && phase.value === 'awaiting_consent') {
        console.info(
          '[rc] un-scoped transient rc:error (',
          msg.code,
          ') during awaiting_consent - ignoring (server owns the consent timeout)',
        )
        return
      }
      // FR-22 part 4 - from here on the error ACTS on the live attempt (it
      // retries it or fails it), so its code belongs in that attempt's
      // record. The ignored cases above never reach this line.
      attemptErrorCode = typeof msg.code === 'string' ? msg.code : 'unknown'
      // (2026-08-05 winhost-a wedge) An un-scoped transient (no session_id -
      // e.g. agent_offline bounced by our own hangup for the PREVIOUS
      // session while the agent's WS flaps) passes the gate and used to
      // failWith a LIVE attempt mid-flight. With an attempt in flight,
      // ride the ladder instead - never kill a live attempt on an
      // un-scoped transient code.
      if (!msg.session_id && sessionId.value && isRetryableRcErrorCode(msg.code) && lastConnectArgs) {
        console.info('[rc] un-scoped transient rc:error (', msg.code, ') during an active attempt - retrying')
        scheduleReconnect({ notifyServer: false })
        return
      }
      // Mid-ladder transients (agent_busy while the old slot frees,
      // agent_offline while the agent WS flaps back) advance the
      // ladder instead of killing it. First-connect errors still fail
      // fast — reconnectAttempt is 0 outside a reconnect cycle.
      if (isRetryableRcErrorCode(msg.code) && reconnectAttempt.value > 0 && lastConnectArgs) {
        console.info('[rc] transient signalling error (', msg.code, ') — retrying')
        scheduleReconnect({ notifyServer: false })
        return
      }
      if (
        msg.code === 'file_child_error' ||
        typeof (msg as { child_id?: unknown }).child_id === 'string'
      ) {
        const errText =
          typeof msg.message === 'string' && msg.message ? msg.message : 'file child error'
        const targetChildId = (msg as { child_id?: unknown }).child_id
        if (typeof targetChildId === 'string' && targetChildId.length > 0) {
          const targetChild = activeChildPeers.get(targetChildId)
          if (targetChild) {
            console.warn('[rc] file-child signalling error — failing target child only:', msg)
            targetChild.reject(new Error(errText))
          } else {
            console.warn('[rc] file-child signalling error for unknown/closed child:', targetChildId)
          }
          return
        }
        console.warn('[rc] file-child signalling error — closing children only:', msg)
        closeAllFileChildren(errText)
        return
      }
      failWith(friendlyRcError(msg.code, msg.message), typeof msg.code === 'string' ? msg.code : 'internal')
    })
  }

  function removeRcHandlers() {
    // P3: remove only THIS composable's subscriptions (see rcUnsubs).
    for (const un of rcUnsubs) un()
    rcUnsubs = []
  }

  function failWith(message: string, code?: string | null) {
    // FR-130 — a hold this failure ends, and nothing left to replace.
    endHold('error')
    replacesId = null
    clearRestartContinuity()
    error.value = message
    errorCode.value = code ?? attemptErrorCode ?? null
    phase.value = 'error'
    cancelReconnect()
    logConnectTiming('closed')
    lastConnectArgs = null
    // #1631 - a request answered by a failing rc:error (or an attempt that
    // died before one went out) leaves nothing for the late-create
    // terminator to release. teardown() bumps `connectGen`, so a connect()
    // still in its pre-flight stops at its next check.
    requestSent = false
    // FR-52 P4e — a failed external session's login is spent either way.
    forgetExternalAuth()
    teardown()
  }

  /**
   * Cancel any pending reconnect timer and reset the attempt counter.
   * Called from `failWith` (terminal error), `disconnect` (user-
   * initiated teardown), and on every successful 'connected'
   * transition (so a stable session that later fails starts the
   * ladder from 250 ms again, not from where it left off).
   */
  function cancelReconnect(opts?: { keepAttempts?: boolean }) {
    if (reconnectTimer !== null) {
      clearTimeout(reconnectTimer)
      reconnectTimer = null
    }
    if (opts?.keepAttempts) return
    reconnectAttempt.value = 0
    deadAirStreak.value = 0
    rehomeStreak = 0
    notice.value = null
  }

  /**
   * Schedule the next reconnect attempt according to
   * `RC_RECONNECT_LADDER_MS`. Cancels any prior schedule (no
   * stacking). Past the ladder it retries every
   * `RC_RECONNECT_STEADY_MS` (`nextReconnectDelayMs`) and never gives
   * up on its own (rc.23); only a missing replay argument fails it.
   *
   * The PC is torn down at schedule time (not retry time) so any
   * lingering ICE / track listeners don't fire on the dead PC while
   * the timer is pending.
   */
  function scheduleReconnect(opts?: { notifyServer?: boolean }) {
    // Replace any prior schedule.
    if (reconnectTimer !== null) {
      clearTimeout(reconnectTimer)
      reconnectTimer = null
    }
    // FR-52 P4e — every automatic retry funnels through here, and an EXTERNAL
    // session takes none: its login opened exactly one session, and another
    // costs the password again — retrying would only spend guesses on a
    // request the server would refuse (spec, open decision 10). The server is
    // still told, so the device's slot frees.
    if (externalMode) {
      if (opts?.notifyServer !== false && sessionId.value) {
        ws.sendRaw({
          t: 'rc:terminate',
          session_id: sessionId.value,
          reason: 'controller_hangup',
        })
      }
      failWith(EXTERNAL_SESSION_ENDED, 'external_session_ended')
      return
    }
    // Without the original connect args we can't retry.
    if (!lastConnectArgs) {
      failWith('peer connection failed', 'peer_connection_failed')
      return
    }
    // FR-22 part 4 - an attempt the ladder is advancing past without a
    // phase bound firing (a transient rc:error it rides, an ICE failure,
    // dead air before the first frame) had no record at all: its recorder
    // was replaced by the next beginAttempt(). Report it FIRST, while the
    // session id is still known. A recorder that already painted is a
    // drop, reported at first paint; logConnectTiming just releases it.
    if (connectTiming) logConnectTiming('retried')
    // FR-121 — a zoned session from a browser on no mesh node that did not
    // connect: the likely reason, said once, while the ladder keeps trying.
    if (zoneRoutePlan(sessionZoneRoute, sessionLocalRelay) === 'no_local_agent') {
      notice.value = ZONE_REQUIRES_MESH_CONTROLLER
      // The browser may be what kept this page from its own MeshHarbor.
      void localNetworkPermission().then((p) => {
        if ((p === 'denied' || p === 'prompt') && notice.value === ZONE_REQUIRES_MESH_CONTROLLER) {
          notice.value = ZONE_NEEDS_LOCAL_ACCESS
        }
      })
    }
    // Free the agent's session slot BEFORE retrying: the default
    // max_simultaneous_sessions is 1, and the agent only notices a
    // dead peer on its own timeout — without this hangup the fresh
    // request bounces off `agent_busy` for many seconds. Skipped
    // (notifyServer: false) when the trigger was the server ending
    // the session itself.
    // FR-130 D5 = A — skipped too for a session the server has told this page
    // is detached (`rc:session.detached`, not resumed since), this redial
    // included when the hold's own deadline started it. Its device is away,
    // so the session ended on the device's side, and the redial's `replaces`
    // records that (`agent_disconnect`, inferred) and gives the org's slot
    // back before the request's gate. A hangup would free nothing the device
    // can hear, and wrote `controller_hangup` for a session nobody hung up
    // (#3604, AC4 cell (d)). A person's Disconnect still says it (`disconnect`).
    if (opts?.notifyServer !== false && sessionId.value && !hold.deviceDetached(sessionId.value)) {
      ws.sendRaw({
        t: 'rc:terminate',
        session_id: sessionId.value,
        reason: 'controller_hangup',
      })
    }
    // FR-130 — a transport signal during a hold keeps today's meaning: the
    // peer failed. A session the server may hold keeps its id, as the
    // `replaces` of every request until one is answered: the hangup above
    // goes nowhere while this page's socket is down, and is not sent for a
    // detached session (spec §4.4, §4.5).
    endHold('transport')
    if (!externalMode && !sharedMode && sessionId.value && hold.resumable(sessionId.value)) replacesId = sessionId.value
    sessionId.value = null
    const attemptIdx = reconnectAttempt.value
    // rc.23 — nextReconnectDelayMs always returns a positive delay
    // now; the loop only exits when the operator clicks Disconnect
    // (which sets lastConnectArgs = null and falls into the failWith
    // above) or the peer transitions back to 'connected'. Removes
    // the "budget exhausted" terminal that frustrated operators on
    // corporate AV-protected hosts where the agent gets killed and
    // restarted repeatedly during large uploads.
    // A cycle that reached `connected` and never saw a frame is DEAD AIR:
    // count it, and let the dead-air ladder raise the floor on the delay.
    // `Math.max` so a genuinely flapping-but-working session keeps the fast
    // ladder — only the frameless case is slowed.
    if (
      isDeadAir({
        mediaEverFlowed,
        connected: phase.value === 'connected',
        // P2d-2 — a session that ended while the agent said it waited for
        // the person at the screen was not dead air either.
        agentSaidNoPixels: mediaUnavailable.value !== null || mediaWaiting.value !== null,
      })
    ) {
      deadAirStreak.value += 1
    }
    const deadAir = deadAirDelayMs(deadAirStreak.value)
    const delay = Math.max(nextReconnectDelayMs(attemptIdx), deadAir)
    if (deadAir > 0) {
      console.warn(
        '[rc] no media on the last',
        deadAirStreak.value,
        'attempts — backing off',
        delay,
        'ms. The device likely has no usable network path to this browser.',
      )
      notice.value = `No video from this device after ${deadAirStreak.value} attempts — retrying every ${Math.round(delay / 1000)}s. Its network may be blocking the connection.`
    }
    reconnectAttempt.value = attemptIdx + 1
    phase.value = 'reconnecting'
    // FR-93 P5j — a computer going to sleep keeps saying so through the redial.
    const kept = waitKeptAcrossReconnect(mediaWaiting.value, Date.now())
    teardown()
    if (kept) mediaWaiting.value = kept
    reconnectTimer = setTimeout(() => {
      reconnectTimer = null
      fireReconnectAttempt()
    }, delay)
  }

  /** The body of a ladder retry. Split out of the timer callback so
   *  the ws.status watcher can fast-path it the moment signalling
   *  comes back instead of sitting out the remaining backoff. */
  function fireReconnectAttempt() {
    const args = lastConnectArgs
    if (!args) return
    if (ws.status !== 'connected') {
      // Firing into a CONNECTING/closed socket silently drops the
      // request (sendRaw only warns) and costs the full signalling
      // timeout. Re-arm instead; the ws.status watcher fast-paths the
      // retry the moment the socket opens.
      scheduleReconnect({ notifyServer: false })
      return
    }
    // `connect()` resets phase / sessionId on entry; the early-
    // return guard for non-{idle,closed,error} states is OK
    // because we set 'reconnecting' which falls outside those.
    // We `await` via .catch so a synchronous throw inside connect
    // chains into another reconnect attempt instead of bubbling
    // unhandled.
    void connect(args.agentId, args.permissions, /* isReconnect */ true).catch(() => {
      scheduleReconnect()
    })
  }

  /**
   * Resolve true the moment the signalling socket reports 'connected',
   * or false after `timeoutMs`. Used by the rc pre-flight so the
   * session request never fires into a CONNECTING socket.
   */
  function waitForWsConnected(timeoutMs: number): Promise<boolean> {
    if (ws.status === 'connected') return Promise.resolve(true)
    return new Promise((resolve) => {
      let timer: ReturnType<typeof setTimeout> | null = null
      const stop = watch(
        () => ws.status,
        (s) => {
          if (s === 'connected') {
            if (timer !== null) clearTimeout(timer)
            stop()
            resolve(true)
          }
        },
      )
      timer = setTimeout(() => {
        stop()
        resolve(false)
      }, timeoutMs)
    })
  }

  // Signalling transport watch: the moment the WS comes back while a
  // ladder timer is pending, retry immediately — the backoff exists to
  // pace attempts against a dead server, not to penalise a recovered
  // one. (Attempts fired while the WS is down send into the void and
  // get re-laddered by the signalling timeout, so this also shortens
  // the worst case after a laptop wake.)
  let answerAcceptedForPc: RTCPeerConnection | null = null
  const notifiedClosedFilesChannels = new WeakSet<RTCDataChannel>()
  function notifyFilesChannelClosed(closedCh: RTCDataChannel): void {
    if (notifiedClosedFilesChannels.has(closedCh)) return
    // Ignore late async close events from channels already superseded by a
    // newer open files channel (teardown/handover already notified the retiring DC).
    if (channels.files && channels.files !== closedCh) return
    notifiedClosedFilesChannels.add(closedCh)
    activeDownloadId = null
    for (const [id, w] of Array.from(pendingResumePromises.entries())) {
      if (w.channel && w.channel !== closedCh) continue
      clearTimeout(w.timer)
      pendingResumePromises.delete(id)
      w.reject(new Error('files channel closed mid-resume'))
    }
    for (const [id, w] of Array.from(pendingProbePromises.entries())) {
      if (w.channel && w.channel !== closedCh) continue
      clearTimeout(w.timer)
      pendingProbePromises.delete(id)
      w.reject(new Error('files channel closed during probe'))
    }
    for (const [reqId, w] of Array.from(pendingDirRequests.entries())) {
      if (w.channel && w.channel !== closedCh) continue
      clearTimeout(w.timer)
      pendingDirRequests.delete(reqId)
      w.reject(new Error('files channel closed during directory listing'))
    }
    const errMsg = 'files channel closed'
    for (const id of Array.from(filesRegistry.keys())) {
      const entry = filesRegistry.get(id)
      if (!entry || entry.status === 'settled' || entry.status === 'finalizing') continue
      if (entry.channel && entry.channel !== closedCh) continue
      entry.channel = undefined
      const rowId = entry.transferRowId || id
      if (entry.kind === 'upload' && supportsResume.value) {
        entry.status = 'pending-resume'
        patchTransfer(rowId, { status: 'reconnecting', error: 'waiting for reconnect' })
        entry.onDcClosed?.()
        continue
      }
      if (entry.kind === 'download' && entry.skipFinalize) {
        // Windowed stream (and its parent row) owns its shared writable across
        // reconnects; notify any active window waiter WITHOUT aborting the
        // shared writable.
        entry.status = 'pending-resume'
        entry.onDcClosed?.()
        continue
      }
      if (entry.kind === 'download' && supportsResume.value && entry.onDcClosed) {
        entry.status = 'pending-resume'
        patchTransfer(rowId, { status: 'reconnecting', error: 'waiting for reconnect' })
        entry.onDcClosed()
        continue
      }
      const settled = settleEntry(id)
      if (!settled) continue
      patchTransfer(rowId, { status: 'error', error: errMsg })
      if (settled.kind === 'upload') {
        settled.onDcClosed?.()
        settled.reject(new Error(errMsg))
      } else if (settled.kind === 'download') {
        if (settled.writable) {
          void settled.writeChain
            .catch(() => {})
            .then(() => settled.writable?.abort(errMsg).catch(() => {}))
        }
        settled.onDcClosed?.()
        settled.reject(new Error(errMsg))
      }
    }
  }

  /** FR-141 — cancel the backoff timer and dial immediately when the target
   *  device announces it is back online (`device:presence` / `agent.is_online`). */
  function retryNowIfReconnecting(why = 'device came back online') {
    if (phase.value === 'reconnecting' && reconnectTimer !== null && ws.status === 'connected') {
      clearTimeout(reconnectTimer)
      reconnectTimer = null
      console.info(`[rc] FR-141: ${why} — retrying immediately`)
      fireReconnectAttempt()
    }
  }

  watch(
    () => agent?.value?.is_online,
    (online, prev) => {
      if (online === true && prev === false) {
        retryNowIfReconnecting('target agent presence flipped online')
      }
    },
  )

  watch(
    () => ws.status,
    (s) => {
      if (s === 'connected' && phase.value === 'reconnecting' && reconnectTimer !== null) {
        clearTimeout(reconnectTimer)
        reconnectTimer = null
        console.info('[rc] signalling restored — retrying immediately')
        fireReconnectAttempt()
      }
    },
  )

  // FR-130 — the page's own socket, for the hold: its loss while a resumable
  // session is live starts one, and its return (`ws:reconnected`, the store's
  // status first) asks the server for the session back at once. Synchronous,
  // so the rejoin goes out on the socket that just opened, before anything else.
  watch(
    () => ws.status,
    (s, prev) => {
      if (s === 'connected' && prev !== 'connected') hold.socketUp()
      else if (s !== 'connected' && prev === 'connected' && phase.value === 'connected') hold.socketDown()
    },
    { flush: 'sync' },
  )

  function teardown() {
    activeReleaseHeldInputs?.()
    stopHeldKeyHeartbeat?.()
    inputSeq = 0
    inputHeartbeatSeq = 0
    abortStandbyHandover(undefined, 'teardown')
    recoveryLadder.reset()
    recoveryTier.value = 0
    peerGuard.reset()
    activePeerGen.value = 0
    standbyHandoverActive.value = false
    standbyRequestTemplate = null
    activeFilesChannel = null
    bindFilesChannel = null
    bindClipboardChannel = null
    workerDecodeStalled = false
    lastUserInputSentAtMs = 0
    lastControlOrCursorInboundMs = 0
    sessionChunkFraming = false
    sessionDcFec = false
    sessionLosslessTiles = false
    sessionFrameTelemetry = false
    sessionCursorClip = false
    // FR-130 — whatever ends the session ends its hold, and the session is no
    // longer one to hold.
    endHold('teardown')
    hold.disarm()
    videoPaintMark.reset()
    // #1631 - invalidate any connect() still in its pre-flight (see
    // `connectGen`): the peer it would build belongs to a state that just
    // ended. Every teardown path - disconnect(), failWith(), a scoped
    // rc:terminate, the ladder - comes through here.
    connectGen += 1
    stopStatsPoll()
    stopMediaWatchdog()
    lastQualitySentAtMs = 0
    lastQualitySentPrev = null
    latestQualitySample = null
    clearPcDisconnectedTimer()
    clearSignalingTimeout()
    stopJankDetector()
    lastBacklogDrops = 0
    struggleWindow.reset()
    // FR-1 P7 — clock sync is per-connection (a reconnect may land on a
    // restarted agent process with a fresh epoch).
    resetClockSync()
    // FR-16 L4 — flush the last batch while the session id still names it.
    stopBench()
    stopWebCodecsPath()
    stopVp9_444Path()
    stopHevcPath()
    closeAllFileChildren('session ended', true)
    fileChildRevoked.value = false
    // Wake any in-flight file transfers attached to the retiring files DC
    // BEFORE removing `channels.files` so automatic reconnect never strands
    // pending waiters (the WeakSet guard deduplicates the browser's later
    // async `onclose` event).
    if (channels.files) {
      notifyFilesChannelClosed(channels.files)
    }
    pendingReliableInput.length = 0
    hidOwners.clear()
    for (const ch of Object.values(channels)) {
      try { ch.close() } catch { /* ignore */ }
    }
    for (const k of Object.keys(channels)) delete channels[k]
    if (pc) {
      try { pc.close() } catch { /* ignore */ }
      pc = null
    }
    answerAcceptedForPc = null
    remoteStream.value = null
    // Stop + drop the host-audio track so the <audio> sink goes silent
    // and the browser releases the decoder. The view's watcher clears
    // the element's srcObject when this flips to null.
    if (remoteAudioStream.value) {
      for (const t of remoteAudioStream.value.getTracks()) {
        try { t.stop() } catch { /* ignore */ }
      }
    }
    remoteAudioStream.value = null
    audioAutoplayBlocked.value = false
    hasMedia.value = false
    remoteDescriptionSet = false
    pendingRemoteIce.length = 0
    localIceOutbox.reset()
    // FR-100 P2a — what the next attempt asks is decided afresh. The verdict
    // (`peerAuth`) stays: the error view reads it after a refusal.
    peerAuthPlan = null
    peerAuthAsked = null
    peerAuthKey = null
    cursor.value = { pos: null, shapes: new Map() }
    mediaIntrinsicW.value = 0
    mediaIntrinsicH.value = 0
    hostLocked.value = false
    hostLockedInput.value = 'suppressed'
    keepBusy.value = null
    displayMatchState.value = null
    currentDesktop.value = 'Default'
    videoInfo.value = null
    // FR-80 — a host whose permission was restored must not keep showing
    // yesterday's reason, and the pill must not carry the last session's
    // codec into one that has not named its own yet.
    mediaUnavailable.value = null
    audioUnavailable.value = null
    mediaWaiting.value = null
    inputReach.value = null
    idleEndsAt.value = null
    hostCursorClipped.value = false
    dcDecoderCodec.value = null
    remoteLayout.value = null
    localClipboardBridge.value = null
    localClipboardBridgePort.value = null
  }

  // Phase 5 — admin break-glass reason for the NEXT `connect()`. The UI sets it
  // (via a confirm dialog) before a forced session; `connect` reads it into the
  // `rc:session.request` and clears it. The server ignores it unless the caller
  // is a validated `ADMINISTRATOR`.
  const overrideReason = ref('')
  // FR-129 - the person's two-factor code for the NEXT `rc:session.request`,
  // set by the viewer right before `connect`. One-shot like `overrideReason`:
  // cleared once sent, so no reconnect or later Connect ever replays a code
  // the device has already spent (it refuses a code used once). ⚠️ Never
  // logged.
  const twoFactorCode = ref('')

  async function connect(
    agentId: string,
    // Multi-user P3: FILES is requested explicitly now that the agent
    // ENFORCES it (it was always implicitly granted under the legacy
    // triple; the server grandfathers exactly that legacy request).
    // FR-85 P3c: RECORD is always asked for. The server strips it, with a
    // reason, unless this controller may record and the device opted in, so
    // asking costs nothing and the answer is what enables the Record button.
    permissions = 'VIEW | INPUT | CLIPBOARD | FILES | RECORD',
    isReconnect = false,
    // The agent's org (tenant hex). Placement-critical: the session
    // request must originate from the pod this org hashes to, and the
    // page URL alone is wrong for cross-org device modals. Optional;
    // falls back to the URL inside expectedOrgTid().
    orgId?: string,
  ) {
    // The reconnect path is allowed to drive `connect` while phase ==
    // 'reconnecting'; user-initiated calls must still be blocked from
    // re-entering an active session BEFORE touching disconnectGeneration or
    // cancelling active file transfers.
    if (
      phase.value !== 'idle'
      && phase.value !== 'closed'
      && phase.value !== 'error'
      && !(isReconnect && phase.value === 'reconnecting')
    ) {
      return // already active
    }
    if (!isReconnect) {
      clearRestartContinuity()
      disconnectGeneration += 1
      settleAllFileTransfersOnDisconnect('switched remote session')
    }
    // FR-52 P4e — an external viewer starts only from a login in hand.
    if (externalMode && !externalAuth) {
      failWith(EXTERNAL_LOGIN_GONE, 'external_login_gone')
      return
    }
    // #1631 - this attempt's generation, re-checked after every suspension
    // below. Taken AFTER the guard: a call rejected above must not touch it,
    // the attempt it would have displaced is still the live one.
    const gen = ++connectGen
    // Capture the original call so a later 'failed' can replay it.
    // Don't clobber on an isReconnect call — that path already has
    // the right args from the original user click.
    if (!isReconnect) {
      lastConnectArgs = { agentId, permissions, orgId }
      copySubject = {
        userId: opts?.userId?.() ?? null,
        view: currentPlatformView(),
        shareId: opts?.shareGrantId?.() ?? null,
      }
      // FR-130 — a fresh request replaces nothing; only a redial does.
      replacesId = null
      // FR-27 P10 - a fresh request is the operator's answer to "the person
      // at the device ended it"; the notice has done its job.
      endedBy.value = null
      // New user-initiated connect - a later retry in THIS cycle must not
      // inherit "the session worked once" from the previous one.
      sessionEverPainted = false
      // Fresh user-initiated connect → reset reconnect state.
      cancelReconnect()
    }
    error.value = null
    errorCode.value = null
    filesGranted.value = false
    sessionId.value = null
    // FR-22 - the clock starts HERE, not at `rc:session.request`.
    // Everything between this point and the request is a wait the
    // operator experiences: re-keying and redialling the signalling
    // socket (up to RC_PREFLIGHT_WS_WAIT_MS on its own), an HTTP fetch
    // for TURN credentials, the local-relay probe and the browser's
    // codec-capability probes. Starting at the request measured none of
    // it, so a connect that spent its whole wait in the pre-flight
    // reported a small TTFF and was reported as healthy - which is
    // exactly the case that reproduced with no snackbar.
    connectTiming = beginAttempt(reconnectAttempt.value + 1, sessionEverPainted)
    attemptErrorCode = null
    armVisibilityTiming()
    // Per-ATTEMPT, not per-user-connect: each retry has to earn "media
    // flowed" again, otherwise one good session would excuse every frameless
    // one that followed it.
    mediaEverFlowed = false
    inputGranted.value = targetAllowsInput() // until rc:session.created reports otherwise
    clipboardGranted.value = true // likewise
    // FR-85 P3c — a recording is granted per session, never carried over.
    recordGranted.value = false
    recordRefused.value = null
    // FR-99 P1c — and so is privacy mode; the last session's channel is gone.
    privacyGranted.value = false
    privacyRefused.value = null
    privacy.detach()
    // FR-101 P2c — each session is told its own refusals.
    featuresRefused.value = {}
    // P6 — fresh session, fresh multi-user state.
    controlState.value = null
    peerCursors.value = {}
    phase.value = 'requesting'

    // PR-1 rc pre-flight: rc is pod-local, so the request must go out
    // on a socket keyed to the agent's org. A live socket dialed with
    // a different key (deep-link race before the org resolved, an org
    // switch under lazy affinity, a cross-org device modal) re-keys +
    // redials FIRST; then wait for OPEN, because sendRaw into a
    // CONNECTING socket is silently dropped and costs the full
    // signalling timeout.
    const expectedOrg = expectedOrgTid(
      isReconnect ? lastConnectArgs?.orgId : orgId,
      location.pathname,
    )
    if (expectedOrg) {
      ws.setTenantAffinity(expectedOrg)
      if (ws.status === 'disconnected') {
        ws.connect()
      } else if (ws.getDialedTid() !== expectedOrg) {
        console.info('[rc] pre-flight: re-keying the signalling socket to the device org')
        ws.forceRedial()
      }
    } else if (ws.status === 'disconnected' && !externalMode && !sharedMode) {
      ws.connect()
    }
    let iceServers: IceServer[] = []
    const localRelayState: {
      desc: LocalRelayDescriptor | null
      appliedToPc: boolean
    } = {
      desc: null,
      appliedToPc: false,
    }
    let attemptPc: RTCPeerConnection | null = null
    // FR-121 — always asked (cached): the hub routes the session by the
    // zone of the mesh node this browser sits on, which only the local agent
    // can name. Applied to the peer here only when the operator opted in;
    // otherwise the hub's `rc:ready` decides (`zoneRoutePlan`).
    const localRelayProbe: Promise<LocalRelayDescriptor | null> | null =
      !externalMode && !sharedMode ? probeLocalRelayCached() : null
    if (localRelayProbe) {
      void localRelayProbe.then((desc) => {
        if (!desc || gen !== connectGen) return
        localRelayState.desc = desc
        sessionLocalRelay = desc
        if (!localRelayEnabled.value) return
        if (attemptPc && pc === attemptPc && !localRelayState.appliedToPc) {
          localRelayState.appliedToPc = true
          iceServers = [localRelayIceServer(desc), ...iceServers]
          lastIceServers = iceServers
          try {
            attemptPc.setConfiguration?.({
              iceServers: iceServers as RTCIceServer[],
              bundlePolicy: 'max-bundle',
            })
          } catch {
            /* Browser may reject dynamic setConfiguration; ignore */
          }
          console.info(
            '[rc] local-relay TURN discovered on this host — relaying via local agent overlay',
            desc.overlay_ip,
          )
        }
      })
    }
    const credsPath =
      externalMode || sharedMode
        ? '/turn/credentials'
        : turnCredsPath(agentId, expectedOrgTid(orgId, location.pathname))
    const turnCredsPromise: Promise<IceServer[]> = fetchOrReuseTurnCredentials(
      credsPath,
      !externalMode && !sharedMode && isRcPreflightOptEnabled(),
    )
    if (ws.status !== 'connected') {
      const ready = await waitForWsConnected(RC_PREFLIGHT_WS_WAIT_MS)
      if (!ready) {
        console.warn('[rc] pre-flight: signalling socket not ready; proceeding (ladder will retry)')
      }
    }
    // #1631 - torn down while we waited for the socket (the operator picked
    // another device, or hung up). Nothing below may run for a dead attempt.
    if (gen !== connectGen) return
    markConnect('ws_ready')

    // Restore the per-agent resolution preference. This has to live
    // here (not at composable-init) because `useRemoteControl()` runs
    // before the route params resolve on some mount paths, and we
    // don't want a stale value from a different agent leaking in.
    resolutionAgentId = agentId
    if (resolutionUserPickedThisSession) {
      // rc.190 (A1) — the user picked a resolution BEFORE connecting (the
      // dropdown next to Connect). Keep it, and persist it now that we
      // finally know which agent it belongs to. Pre-fix this line
      // unconditionally overwrote the pick with the stored value
      // — the "initial resolution selection in the dropdown doesn't work"
      // field bug.
      persistResolution(agentId, resolution.value)
    } else {
      const stored = readStoredResolution(agentId)
      if (stored.mode === 'fit' && latestFitDims && !opts?.displayMatchEnabled?.()) {
        resolution.value = {
          mode: 'fit',
          width: latestFitDims.width,
          height: latestFitDims.height,
        }
      } else {
        resolution.value = stored
      }
    }

    // Per-agent codec override — same shape as the resolution block above,
    // including its rc.190 guard: a pick made BEFORE connect wins over the
    // stored override (and is persisted now that the agent is known); the
    // restore path is persist-FREE so agent X's override never rewrites the
    // global default other agents inherit.
    codecAgentId = agentId
    switch (
      codecConnectAction(codecUserPickedThisSession, readStoredCodecChoice(agentId))
    ) {
      case 'persist-pick':
        persistCodecChoice(agentId, codecChoice.value)
        break
      case 'apply-stored':
        applyCodecChoiceSettings(readStoredCodecChoice(agentId) as RcCodecChoice)
        break
      case 'none':
        break
    }

    // Inspect what video codecs this browser can decode so the agent
    // can pick the best intersection with its own AgentCaps.codecs
    // (Phase 2 negotiation, 2B.2). Filtered to the codecs we'd ever
    // negotiate: H.264 universal, H.265 + AV1 = bandwidth wins,
    // VP9 = WebRTC-mandatory, VP8 = legacy. Browsers without
    // RTCRtpReceiver.getCapabilities (older Safari/Firefox) get an
    // empty list and the agent falls back to H.264-only.
    const allBrowserCaps = inspectBrowserVideoCodecs()
    const browserCaps = filterCapsByPreference(allBrowserCaps, preferredCodec.value)
    if (opts?.childDownloadConnections === undefined) {
      const storedChildren = readStoredChildConnections()
      if (storedChildren > 0 && concurrentDownloadChildren.value === 0) {
        concurrentDownloadChildren.value = storedChildren
      }
    }
    if (opts?.childUploadConnections === undefined) {
      const storedUploadChildren = readStoredUploadChildConnections()
      if (storedUploadChildren > 0 && concurrentUploadChildren.value === 0) {
        concurrentUploadChildren.value = storedUploadChildren
      }
    }
    if (!externalMode && !sharedMode && concurrentDownloadChildren.value >= 1) {
      if (!browserCaps.includes('file-child-download')) {
        browserCaps.push('file-child-download')
      }
    }
    if (!externalMode && !sharedMode && concurrentUploadChildren.value >= 1) {
      if (!browserCaps.includes('file-child-upload')) {
        browserCaps.push('file-child-upload')
      }
    }
    fileChildRevoked.value = false
    fileChildKeyPair = null
    fileChildRegistered = false
    if (allBrowserCaps.length > 0) {
      // Surface both lists in the console — useful when debugging
      // "why didn't H.265 negotiate" on a session. Shown as the raw
      // browser list ∩ forced preference → sent list.
      console.info(
        '[rc] browser codecs:',
        allBrowserCaps.join(', '),
        preferredCodec.value ? `(forced ${preferredCodec.value})` : '',
        '→ sending to agent:',
        browserCaps.join(', '),
      )
    }

    // Pull TURN creds before creating the PC so the first gather uses them.
    // FR-115 P4b — charged to the device's org; an external session names
    // neither id (its device is a connect code here), so it stays uncharged.
    iceServers = await turnCredsPromise
    if (gen !== connectGen) return // #1631 - torn down during the TURN fetch
    markConnect('turn_ready')

    // loopback-TURN corp-relay (Phase 2): started at the beginning of
    // connect() in parallel with /ws and TURN credentials. If it already
    // resolved by now, prepend it immediately; if it is still pending,
    // do not block rc:session.request — the completion callback above
    // updates the live PC via setConfiguration for trickle ICE.
    const earlyLocalRelay = localRelayEnabled.value ? localRelayState.desc : null
    if (earlyLocalRelay && !localRelayState.appliedToPc) {
      localRelayState.appliedToPc = true
      iceServers = [localRelayIceServer(earlyLocalRelay), ...iceServers]
      console.info(
        '[rc] local-relay TURN discovered on this host — relaying via local agent overlay',
        earlyLocalRelay.overlay_ip,
      )
    }
    // #1631 - the last suspension before the peer exists. A disconnect()
    // during any wait above must never leave a peer that nothing will close
    // (its ICE sockets outlive the composable - see the socket-leak note in
    // docs/tunnels.md), nor send a request on behalf of a torn-down state.
    if (gen !== connectGen) return
    lastIceServers = iceServers
    localIceOutbox.reset()

    pc = new RTCPeerConnection({
      iceServers: iceServers as RTCIceServer[],
      bundlePolicy: 'max-bundle',
    })
    attemptPc = pc
    const peerGen = peerGuard.setPrimary(null)
    activePeerGen.value = peerGen
    // e2e hook (FR-61): the live PC, so specs can assert framesDecoded via
    // getStats() instead of settling for currentTime heuristics — the hook
    // remote-session-smoke.spec.ts documents wishing it had.
    ;(window as unknown as Record<string, unknown>).__meshharbor_remote_pc = pc

    attachPrimaryPcListeners(pc, peerGen)

    // Declare we want to *receive* video from the agent. Without this line
    // the offer has no m=video section, so the agent's answer can't include
    // one either — ontrack never fires and hasMedia stays false. See the
    // peer-side mirror in agents/meshharbord/src/peer.rs (add_track).
    pc.addTransceiver('video', { direction: 'recvonly' })

    // Opt-in host audio: declare a recvonly audio transceiver so the
    // offer carries an m=audio section the agent can answer with its
    // Opus track. Only when the user asked for it — otherwise no audio
    // m-line is offered and the agent adds no audio track (mirrors the
    // `audio_enabled` request flag). The agent still gates on its own
    // `AgentCaps.audio` advertising `"opus"`, so this is a safe no-op
    // against agents without the audio feature.
    if (audioEnabled.value) {
      pc.addTransceiver('audio', { direction: 'recvonly' })
    }

    // Create the four data channels up front per architecture doc §5.
    // Reliability profiles match the doc: unreliable+unordered for input,
    // reliable+ordered for everything else.
    channels.input = pc.createDataChannel('input', {
      ordered: false,
      maxRetransmits: 0,
    })
    // Reliable ordered companion lane for stateful key/button/text edges so
    // loss or reordering on the unreliable motion lane cannot strand held keys.
    channels.inputReliable = pc.createDataChannel('input-reliable', {
      ordered: true,
    })
    channels.control = pc.createDataChannel('control', { ordered: true })
    // #2638 - a request held for an earlier session's channel never carries
    // over into this one.
    heldDisplayMatch.clear()
    // Cursor channel: reliable + ordered because a dropped `cursor:
    // shape` message would leave the browser unable to render the
    // current cursor. Position-only updates would also be fine
    // unordered, but muxing both on one channel means we use the
    // stricter policy.
    channels.cursor = pc.createDataChannel('cursor', { ordered: true })
    channels.clipboard = pc.createDataChannel('clipboard', { ordered: true })
    // v2 — the clipboard DC carries binary PNG frames; without an
    // explicit binaryType some browsers deliver Blobs (the files DC
    // defends both, the video DCs pin arraybuffer — same here).
    channels.clipboard.binaryType = 'arraybuffer'
    let sharedClipboardOnMessage: ((ev: MessageEvent) => void) | null = null
    bindClipboardChannel = (clipCh: RTCDataChannel) => {
      clipCh.onopen = () => {
        if (channels.clipboard !== clipCh) return
        if (clipboardAutoSyncEnabled.value) {
          void probeLocalClipboardBridge().finally(() => {
            if (channels.clipboard !== clipCh || clipCh.readyState !== 'open') return
            sendClipboardSubscription(true)
            startClipboardSyncTriggers()
            void syncLocalClipboardToRemote('connect')
          })
        }
      }
      clipCh.onclose = () => {
        if (channels.clipboard !== clipCh) return
        stopClipboardSyncTriggers()
      }
      clipCh.onmessage = (ev) => sharedClipboardOnMessage?.(ev)
    }
    bindClipboardChannel(channels.clipboard)
    channels.files = pc.createDataChannel('files', { ordered: true })
    channels.files.binaryType = 'arraybuffer'
    // FR-85 P3c — NOT the `record` channel: no grant has been seen yet (the
    // session request goes out below). `rc:session.created` opens it
    // (`openRecordChannel`).

    // Persistent listener on the `files` DC.
    activeFilesChannel = channels.files
    const onFilesMessage = (ev: MessageEvent) => {
      if (channels.files !== activeFilesChannel) return
      if (typeof ev.data !== 'string') {
        // Binary frame — route to the active download's writable
        // or Blob accumulator. If no active download, drop (would
        // be a protocol violation; agent shouldn't send binaries
        // without a preceding files:offer).
        if (!activeDownloadId) return
        const entry = filesRegistry.get(activeDownloadId)
        if (!entry || entry.kind !== 'download' || entry.status === 'settled' || entry.status === 'finalizing') return
        // ev.data may be ArrayBuffer or Blob depending on the DC's
        // binaryType. webrtc-rs DCs default to ArrayBuffer.
        const data = ev.data as ArrayBuffer | Blob
        if (data instanceof ArrayBuffer && !entry.hasPendingBlob) {
          appendDownloadChunk(entry, data)
        } else if (data instanceof ArrayBuffer) {
          const chunkLen = data.byteLength
          const nextQueued = (entry.pendingWriteBytes ?? 0) + chunkLen
          entry.pendingWriteBytes = nextQueued
          if (entry.saveMode === 'stream' && nextQueued > DOWNLOAD_STREAM_INFLIGHT_CAP) {
            abortDownloadStreamCap(entry)
            return
          }
          if (
            entry.saveMode === 'blob' &&
            entry.bytesReceived + nextQueued > DOWNLOAD_BLOB_HARD_CAP
          ) {
            const id = activeDownloadId
            if (id) {
              const ch = channels.files
              if (ch && ch.readyState === 'open') {
                try { ch.send(JSON.stringify({ t: 'files:cancel', id })) } catch { /* dropped */ }
              }
              const settled = settleEntry(id)
              if (settled?.kind === 'download') {
                const msg = `download exceeds ${Math.round(DOWNLOAD_BLOB_HARD_CAP / (1024 * 1024 * 1024))} GiB browser-memory cap (use Chrome for streaming downloads)`
                patchTransfer(settled.transferRowId || id, { status: 'error', error: msg })
                settled.onDcClosed?.()
                settled.reject(new Error(msg))
              }
              activeDownloadId = null
            }
            return
          }
          entry.writeChain = entry.writeChain
            .then(async () => {
              if ((entry.status as string) === 'settled' || entry.writeError) return
              await appendDownloadChunk(entry, data, true)
            })
            .catch((e: unknown) => {
              if (!entry.writeError) {
                entry.writeError = e instanceof Error ? e : new Error(String(e))
              }
            })
            .finally(() => {
              entry.pendingWriteBytes = Math.max(0, (entry.pendingWriteBytes ?? 0) - chunkLen)
            })
        } else if (data instanceof Blob) {
          entry.hasPendingBlob = true
          const blobLen = data.size
          const nextQueued = (entry.pendingWriteBytes ?? 0) + blobLen
          entry.pendingWriteBytes = nextQueued
          if (entry.saveMode === 'stream' && nextQueued > DOWNLOAD_STREAM_INFLIGHT_CAP) {
            abortDownloadStreamCap(entry)
            return
          }
          if (
            entry.saveMode === 'blob' &&
            entry.bytesReceived + nextQueued > DOWNLOAD_BLOB_HARD_CAP
          ) {
            const id = activeDownloadId
            if (id) {
              const ch = channels.files
              if (ch && ch.readyState === 'open') {
                try { ch.send(JSON.stringify({ t: 'files:cancel', id })) } catch { /* dropped */ }
              }
              const settled = settleEntry(id)
              if (settled?.kind === 'download') {
                const msg = `download exceeds ${Math.round(DOWNLOAD_BLOB_HARD_CAP / (1024 * 1024 * 1024))} GiB browser-memory cap (use Chrome for streaming downloads)`
                patchTransfer(settled.transferRowId || id, { status: 'error', error: msg })
                settled.onDcClosed?.()
                settled.reject(new Error(msg))
              }
              activeDownloadId = null
            }
            return
          }
          // Serialize async Blob conversion INSIDE entry.writeChain so arrival
          // order is strictly preserved and files:eof awaiting writeChain can
          // never race ahead of unread Blob chunks, while bounding queued Blob
          // bytes BEFORE retaining them under DOWNLOAD_STREAM_INFLIGHT_CAP.
          entry.writeChain = entry.writeChain
            .then(async () => {
              if ((entry.status as string) === 'settled' || entry.writeError) return
              const buf = await data.arrayBuffer()
              if ((entry.status as string) === 'settled' || entry.writeError) return
              await appendDownloadChunk(entry, buf, true)
            })
            .catch((e: unknown) => {
              if (!entry.writeError) {
                entry.writeError = e instanceof Error ? e : new Error(String(e))
              }
            })
            .finally(() => {
              entry.pendingWriteBytes = Math.max(0, (entry.pendingWriteBytes ?? 0) - blobLen)
            })
        }
        return
      }
      let msg: {
        t?: string
        id?: string
        req_id?: string
        name?: string
        size?: number | null
        mime?: string
        path?: string
        parent?: string | null
        entries?: DirEntry[]
        bytes?: number
        offset?: number
        etag?: string
        sha256?: string
        prefix_sha256?: string
        message?: string
        /** rc.19 files:resumed reply — server-authoritative offset
         *  the browser should re-pump from. */
        accepted_offset?: number
      }
      try {
        msg = JSON.parse(ev.data)
      } catch {
        return
      }
      const id = typeof msg.id === 'string' ? msg.id : ''
      // Directory listing replies are demuxed by req_id, not id.
      if (msg.t === 'files:dir-list') {
        const reqId = typeof msg.req_id === 'string' ? msg.req_id : ''
        const pending = settleDirRequest(reqId)
        if (pending) {
          pending.resolve({
            path: String(msg.path ?? ''),
            parent: typeof msg.parent === 'string' ? msg.parent : null,
            entries: Array.isArray(msg.entries) ? msg.entries : [],
          })
        }
        return
      } else if (msg.t === 'files:dir-error') {
        const reqId = typeof msg.req_id === 'string' ? msg.req_id : ''
        const pending = settleDirRequest(reqId)
        if (pending) {
          pending.reject(new Error(String(msg.message ?? 'agent dir error')))
        }
        return
      }
      if (msg.t === 'files:complete') {
        const resumeWaiter = pendingResumePromises.get(id)
        if (resumeWaiter) {
          clearTimeout(resumeWaiter.timer)
          pendingResumePromises.delete(id)
          resumeWaiter.resolve({ acceptedOffset: Number(msg.bytes ?? 0) })
        }
        const entry = settleEntry(id)
        if (entry?.kind === 'upload') {
          const rowId = entry.transferRowId || id
          if (entry.copyDestination && (entry.onAccepted || msg.bytes !== entry.file.size || !msg.sha256 ||
              typeof msg.path !== 'string' || !inCopyDirectory(msg.path, entry.copyDestination))) {
            const errMsg = 'destination did not confirm the requested folder and file size'
            patchTransfer(rowId, { status: 'error', error: errMsg })
            entry.onDcClosed?.()
            entry.reject(new Error(errMsg))
            return
          }
          const parsedSha = parseStrictSha256Hex(msg.sha256)
          if (
            !parsedSha.valid ||
            (parsedSha.value &&
              entry.expectedSha256 &&
              parsedSha.value !== entry.expectedSha256.toLowerCase())
          ) {
            const errMsg = !parsedSha.valid
              ? 'malformed SHA-256 digest in complete ack'
              : 'upload SHA-256 mismatch in complete ack'
            patchTransfer(rowId, { status: 'error', error: errMsg })
            entry.onDcClosed?.()
            entry.reject(new Error(errMsg))
            return
          }
          patchTransfer(rowId, { status: 'complete', bytes: Number(msg.bytes ?? 0) })
          entry.onDcClosed?.()
          entry.resolve({ path: String(msg.path ?? ''), bytes: Number(msg.bytes ?? 0) })
        }
      } else if (msg.t === 'files:error') {
        const errMsg = String(msg.message ?? 'agent error')
        const waiter = pendingResumePromises.get(id)
        if (waiter) {
          clearTimeout(waiter.timer)
          pendingResumePromises.delete(id)
          waiter.reject(new Error(errMsg))
          return
        }
        const probeWaiter = pendingProbePromises.get(id)
        if (probeWaiter) {
          clearTimeout(probeWaiter.timer)
          pendingProbePromises.delete(id)
          probeWaiter.reject(new Error(errMsg))
          return
        }
        // Check if a resumed download hit remote-file mutation (etag mismatch)
        // or raced a just-cancelled previous outgoing pump slot — let the
        // download wrapper reset/retry cleanly instead of failing.
        const currentEntry = filesRegistry.get(id)
        if (
          currentEntry?.kind === 'download' &&
          currentEntry.status !== 'settled' &&
          currentEntry.onEtagMismatch &&
          /etag mismatch|exceeds file size|another outgoing transfer is already active/i.test(errMsg)
        ) {
          if (id === activeDownloadId) activeDownloadId = null
          currentEntry.onEtagMismatch(errMsg)
          return
        }
        const entry = settleEntry(id)
        if (!entry) return
        const rowId = entry.transferRowId || id
        if (entry.kind === 'download' && entry.skipFinalize) {
          if (id === activeDownloadId) activeDownloadId = null
          entry.reject(new Error(errMsg))
          return
        }
        patchTransfer(rowId, { status: 'error', error: errMsg })
        entry.onDcClosed?.()
        if (entry.kind === 'upload') {
          entry.reject(new Error(errMsg))
        } else {
          if (id === activeDownloadId) activeDownloadId = null
          if (entry.writable) {
            void entry.writeChain
              .catch(() => {})
              .then(() => entry.writable?.abort(errMsg).catch(() => {}))
          }
          entry.reject(new Error(errMsg))
        }
      } else if (msg.t === 'files:progress') {
        const bytes = Number(msg.bytes ?? 0)
        const entry = filesRegistry.get(id)
        const rowId = entry?.transferRowId || id
        if (entry?.kind === 'upload') {
          entry.bytesAcked = bytes
          patchTransfer(rowId, { status: 'running', bytes })
        } else if (!entry) {
          patchTransfer(rowId, { status: 'running', bytes })
        }
      } else if (msg.t === 'files:resumed') {
        const waiter = pendingResumePromises.get(id)
        if (waiter) {
          clearTimeout(waiter.timer)
          pendingResumePromises.delete(id)
          const parsedPrefix = parseStrictSha256Hex(msg.prefix_sha256)
          if (!parsedPrefix.valid) {
            waiter.reject(new Error('malformed prefix_sha256 in files:resumed'))
          } else {
            waiter.resolve({
              acceptedOffset: Number(msg.accepted_offset ?? 0),
              prefixSha256: parsedPrefix.value ?? undefined,
            })
          }
        }
      } else if (msg.t === 'files:accepted') {
        const entry = filesRegistry.get(id)
        if (entry?.kind === 'upload') entry.onAccepted?.(typeof msg.path === 'string' ? msg.path : '')
        patchTransfer(entry?.transferRowId || id, { status: 'running' })
      } else if (msg.t === 'files:offer') {
        const probeWaiter = pendingProbePromises.get(id)
        if (probeWaiter) {
          probeWaiter.name = String(msg.name ?? 'download.bin')
          probeWaiter.size = typeof msg.size === 'number' ? msg.size : null
          probeWaiter.mime = typeof msg.mime === 'string' ? msg.mime : undefined
          probeWaiter.etag = typeof msg.etag === 'string' && msg.etag.length > 0 ? msg.etag : undefined
          return
        }
        const entry = filesRegistry.get(id)
        if (!entry || entry.kind !== 'download' || entry.status === 'settled' || entry.status === 'finalizing') return
        const offeredOffset = typeof msg.offset === 'number' && msg.offset > 0 ? msg.offset : 0
        const requestedOffset = entry.requestedOffset ?? 0
        const offeredEtag = typeof msg.etag === 'string' && msg.etag.length > 0 ? msg.etag : undefined
        const offeredSize = typeof msg.size === 'number' ? msg.size : null
        if (entry.copySize !== undefined && (offeredSize !== entry.copySize || msg.name !== entry.suggestedName)) {
          cancelDownload(id)
          return
        }
        // Validate resumed/windowed offers BEFORE mutating entry.expectedSize or entry.etag!
        const offsetBad =
          requestedOffset > 0
            ? typeof msg.offset !== 'number' || offeredOffset !== requestedOffset
            : typeof msg.offset === 'number' && msg.offset !== 0
        const etagBad =
          (requestedOffset > 0 || entry.skipFinalize) &&
          Boolean(entry.etag) &&
          offeredEtag !== entry.etag
        const sizeBad =
          (requestedOffset > 0 || entry.skipFinalize) &&
          entry.expectedSize !== null &&
          offeredSize !== entry.expectedSize
        if (offsetBad || etagBad || sizeBad) {
          const ch = channels.files
          if (ch && ch.readyState === 'open') {
            try { ch.send(JSON.stringify({ t: 'files:cancel', id })) } catch { /* ignore */ }
          }
          if (id === activeDownloadId) activeDownloadId = null
          const mismatchMsg = offsetBad
            ? `agent offered offset ${String(msg.offset ?? 0)} for requested ${requestedOffset}`
            : 'remote file changed during download (etag mismatch)'
          if (entry.onEtagMismatch) {
            entry.onEtagMismatch(mismatchMsg)
          } else {
            const settled = settleEntry(id)
            if (settled?.kind === 'download') {
              patchTransfer(settled.transferRowId || id, { status: 'error', error: mismatchMsg })
              if (settled.writable) {
                void settled.writeChain.catch(() => {}).then(() => settled.writable?.abort(mismatchMsg).catch(() => {}))
              }
              settled.onDcClosed?.()
              settled.reject(new Error(mismatchMsg))
            }
          }
          return
        }
        entry.name = String(msg.name ?? entry.suggestedName ?? 'download.bin')
        entry.expectedSize = offeredSize
        entry.mime = typeof msg.mime === 'string' ? msg.mime : undefined
        if (offeredEtag) {
          entry.etag = offeredEtag
        }
        if (offeredOffset === 0 && entry.bytesReceived > 0) {
          // Cleanly reset sink before accepting a byte-0 offer.
          if (
            entry.saveMode === 'stream' &&
            entry.writable &&
            (typeof entry.writable.truncate !== 'function' || typeof entry.writable.seek !== 'function')
          ) {
            const ch = channels.files
            if (ch && ch.readyState === 'open') {
              try { ch.send(JSON.stringify({ t: 'files:cancel', id })) } catch { /* ignore */ }
            }
            const settled = settleEntry(id)
            if (settled?.kind === 'download') {
              const errMsg = 'stream sink cannot rewind for full restart'
              patchTransfer(settled.transferRowId || id, { status: 'error', error: errMsg })
              void settled.writeChain.catch(() => {}).then(() => settled.writable?.abort(errMsg).catch(() => {}))
              settled.onDcClosed?.()
              settled.reject(new Error(errMsg))
            }
            return
          }
          entry.bytesReceived = 0
          entry.blobs = []
          entry.writeError = null
          if (entry.saveMode === 'stream' && entry.writable) {
            const w = entry.writable
            entry.writeChain = entry.writeChain
              .catch(() => {})
              .then(async () => {
                await w.truncate!(0)
                await w.seek!(0)
              })
              .catch((e: unknown) => {
                entry.writeError = e instanceof Error ? e : new Error(String(e))
              })
          }
        }
        entry.segmentStartOffset = offeredOffset
        entry.segmentBytes = 0
        entry.segmentHasher.reset()
        activeDownloadId = id
        patchTransfer(entry.transferRowId || id, {
          status: 'running',
          name: entry.name,
          total: entry.expectedSize,
          bytes: entry.bytesReceived,
        })
        if (entry.saveMode === 'pending') {
          entry.saveMode = 'blob'
        }
      } else if (msg.t === 'files:eof') {
        const probeWaiter = pendingProbePromises.get(id)
        if (probeWaiter) {
          clearTimeout(probeWaiter.timer)
          pendingProbePromises.delete(id)
          probeWaiter.resolve({
            name: probeWaiter.name ?? 'download.bin',
            size: probeWaiter.size ?? null,
            mime: probeWaiter.mime,
            etag: probeWaiter.etag,
          })
          return
        }
        const entry = filesRegistry.get(id)
        if (!entry || entry.kind !== 'download' || entry.status === 'settled' || entry.status === 'finalizing') return
        const parsedSha = parseStrictSha256Hex(msg.sha256)
        const reportedSegmentBytes = typeof msg.bytes === 'number' ? msg.bytes : entry.segmentBytes
        // Mark 'finalizing' synchronously BEFORE awaiting writeChain/finalizeDownload
        // so a DC close during local disk flush can never flip this completed
        // download back into 'pending-resume' or abort the local file handle.
        entry.status = 'finalizing'
        if (id === activeDownloadId) activeDownloadId = null
        void entry.writeChain
          .then(async () => {
            if ((entry.status as string) === 'settled') return
            if (!parsedSha.valid) {
              throw new Error('download SHA-256 verification failed: malformed digest in files:eof')
            }
            if (entry.copySize !== undefined && (!parsedSha.value || entry.expectedSize !== entry.copySize)) {
              throw new Error('file copy requires a verified offer and digest')
            }
            if (entry.writeError) {
              throw entry.writeError
            }
            if (entry.segmentBytes !== reportedSegmentBytes) {
              throw new Error(
                `download truncated: received ${entry.segmentBytes} of ${reportedSegmentBytes} segment bytes`,
              )
            }
            if (entry.requestedLength !== undefined) {
              if (entry.segmentBytes !== entry.requestedLength) {
                throw new Error(
                  `download window size mismatch: received ${entry.segmentBytes} of ${entry.requestedLength} bytes`,
                )
              }
            } else if (entry.expectedSize !== null && entry.bytesReceived !== entry.expectedSize) {
              throw new Error(
                `download size mismatch: received ${entry.bytesReceived} of ${entry.expectedSize} bytes`,
              )
            }
            if (parsedSha.value) {
              const actualSha = entry.segmentHasher.digestHex()
              if (actualSha !== parsedSha.value) {
                throw new Error(
                  `download SHA-256 verification failed: expected ${parsedSha.value}, got ${actualSha}`,
                )
              }
            }
            if (entry.skipFinalize) {
              const settled = settleEntry(id)
              if (settled?.kind === 'download') {
                settled.resolve({ name: entry.name, bytes: entry.bytesReceived })
              }
              return
            }
            await finalizeDownload(entry, entry.bytesReceived)
            const settled = settleEntry(id)
            if (settled?.kind === 'download') {
              patchTransfer(settled.transferRowId || id, {
                status: 'complete',
                bytes: entry.bytesReceived,
              })
              settled.onDcClosed?.()
              settled.resolve({ name: entry.name, bytes: entry.bytesReceived })
            }
          })
          .catch((err: unknown) => {
            const settled = settleEntry(id)
            if (settled?.kind === 'download') {
              const errMsg = err instanceof Error ? err.message : String(err)
              if (settled.skipFinalize) {
                settled.reject(new Error(errMsg))
                return
              }
              patchTransfer(settled.transferRowId || id, { status: 'error', error: errMsg })
              if (settled.writable) {
                void settled.writable.abort(errMsg).catch(() => {})
              }
              settled.onDcClosed?.()
              settled.reject(new Error(errMsg))
            }
          })
      }
    }
    bindFilesChannel = (fCh: RTCDataChannel) => {
      fCh.onmessage = (ev) => {
        if (channels.files !== fCh || activeFilesChannel !== fCh) return
        onFilesMessage(ev)
      }
      fCh.onclose = () => {
        if (activeFilesChannel === fCh) {
          notifyFilesChannelClosed(fCh)
        }
      }
    }
    bindFilesChannel(channels.files)

    // Subscribe to the clipboard DC. Agent -> browser messages are
    // `clipboard:content` (single-envelope reply to a read),
    // `clipboard:content-chunk` (rc.44+ chunked reply, multiple
    // envelopes carrying the same `req_id` until `last: true`), and
    // `clipboard:error` (read or write failure). Pending-read promises
    // are keyed by the req_id we stamp on outbound `clipboard:read`
    // messages so interleaved reads resolve independently.
    const pendingClipboardReadChunks = new Map<number, string>()
    // v2 — chunked change-event reassembly (keyed by event_id) and the
    // inbound agent→browser rich stream (image OR html — one at a
    // time; the agent serializes them). A 15 s inactivity timer drops
    // half streams.
    const pendingClipboardEventChunks = new Map<string, string>()
    let inboundClipRich: {
      id: string
      kind: 'image' | 'html' | 'native'
      w: number
      h: number
      rtfBytes: number
      htmlBytes: number
      declared: number
      chunks: BlobPart[]
      received: number
      reqId: number | null
      timer: ReturnType<typeof setTimeout>
    } | null = null
    const dropInboundClipRich = () => {
      if (inboundClipRich) {
        clearTimeout(inboundClipRich.timer)
        inboundClipRich = null
      }
    }
    const armInboundClipRichTimer = () => {
      if (!inboundClipRich) return
      clearTimeout(inboundClipRich.timer)
      inboundClipRich.timer = setTimeout(() => {
        console.debug('[rc] clipboard rich stream timed out; dropping')
        dropInboundClipRich()
      }, 15_000)
    }
    /** Resolve a completed rich stream: answer to a rich read (req_id)
     *  or unsolicited change event → apply locally. */
    const finishInboundClipRich = (content: RemoteClipContent, reqId: number | null) => {
      if (reqId != null && content.kind !== 'text') {
        const rich = pendingClipboardRichReads.get(reqId)
        if (rich) {
          pendingClipboardRichReads.delete(reqId)
          const textPending = pendingClipboardReads.get(reqId)
          if (textPending) {
            clearTimeout(textPending.timer)
            pendingClipboardReads.delete(reqId)
          }
          rich.resolve(content)
          return
        }
      }
      applyRemoteClipboard(content)
    }
    sharedClipboardOnMessage = (ev) => {
      if (typeof ev.data !== 'string') {
        // v2 — binary frame for the announced inbound rich stream.
        if (!inboundClipRich) return
        const data = ev.data as ArrayBuffer | Blob
        const size = data instanceof Blob ? data.size : data.byteLength
        if (inboundClipRich.received + size > inboundClipRich.declared) {
          console.debug('[rc] clipboard rich stream overflowed declared bytes; dropping')
          dropInboundClipRich()
          return
        }
        inboundClipRich.chunks.push(data)
        inboundClipRich.received += size
        armInboundClipRichTimer()
        return
      }
      let msg: {
        t?: string
        req_id?: number | null
        id?: string
        text?: string
        message?: string
        last?: boolean
        kind?: string
        event_id?: string
        seq?: number
        w?: number
        h?: number
        bytes?: number
        html_bytes?: number
        text_bytes?: number
        rtf_bytes?: number
      }
      try {
        msg = JSON.parse(ev.data)
      } catch {
        return
      }
      if (msg.t === 'clipboard:write-ack') {
        settleClipboardAck(msg.id)
        return
      }
      if (msg.t === 'clipboard:event') {
        if (msg.kind === 'text' && typeof msg.text === 'string') {
          applyRemoteClipboard({ kind: 'text', text: msg.text })
        }
        return
      }
      if (msg.t === 'clipboard:event-chunk') {
        const eventId = typeof msg.event_id === 'string' ? msg.event_id : null
        if (eventId == null) return
        const chunk = typeof msg.text === 'string' ? msg.text : ''
        const acc = (pendingClipboardEventChunks.get(eventId) ?? '') + chunk
        if (acc.length > CLIPBOARD_MAX_BYTES) {
          pendingClipboardEventChunks.delete(eventId)
          return
        }
        if (msg.last === true) {
          pendingClipboardEventChunks.delete(eventId)
          applyRemoteClipboard({ kind: 'text', text: acc })
        } else {
          pendingClipboardEventChunks.set(eventId, acc)
        }
        return
      }
      if (msg.t === 'clipboard:img-begin') {
        const declared = typeof msg.bytes === 'number' ? msg.bytes : 0
        if (
          typeof msg.id !== 'string' ||
          declared <= 0 ||
          declared > CLIPBOARD_IMAGE_MAX_BYTES
        ) {
          return
        }
        dropInboundClipRich()
        inboundClipRich = {
          id: msg.id,
          kind: 'image',
          w: typeof msg.w === 'number' ? msg.w : 0,
          h: typeof msg.h === 'number' ? msg.h : 0,
          rtfBytes: 0,
          htmlBytes: 0,
          declared,
          chunks: [],
          received: 0,
          reqId: typeof msg.req_id === 'number' ? msg.req_id : null,
          timer: setTimeout(() => dropInboundClipRich(), 15_000),
        }
        return
      }
      if (msg.t === 'clipboard:html-begin') {
        const htmlBytes = typeof msg.html_bytes === 'number' ? msg.html_bytes : 0
        const textBytes = typeof msg.text_bytes === 'number' ? msg.text_bytes : 0
        const declared = htmlBytes + textBytes
        if (
          typeof msg.id !== 'string' ||
          htmlBytes <= 0 ||
          declared > CLIPBOARD_HTML_MAX_BYTES
        ) {
          return
        }
        dropInboundClipRich()
        inboundClipRich = {
          id: msg.id,
          kind: 'html',
          w: 0,
          h: 0,
          rtfBytes: 0,
          htmlBytes,
          declared,
          chunks: [],
          received: 0,
          reqId: typeof msg.req_id === 'number' ? msg.req_id : null,
          timer: setTimeout(() => dropInboundClipRich(), 15_000),
        }
        return
      }
      if (msg.t === 'clipboard:native-begin') {
        const rtfBytes = typeof msg.rtf_bytes === 'number' ? msg.rtf_bytes : 0
        const htmlBytes = typeof msg.html_bytes === 'number' ? msg.html_bytes : 0
        const textBytes = typeof msg.text_bytes === 'number' ? msg.text_bytes : 0
        const declared = rtfBytes + htmlBytes + textBytes
        // All three lengths must be non-negative and the rtf+html split
        // must fall inside the declared total, else the native-end
        // reassembly would mis-slice on a malformed/hostile header.
        if (
          typeof msg.id !== 'string' ||
          rtfBytes <= 0 ||
          htmlBytes < 0 ||
          textBytes < 0 ||
          rtfBytes + htmlBytes > declared ||
          declared > CLIPBOARD_NATIVE_MAX_BYTES
        ) {
          return
        }
        dropInboundClipRich()
        inboundClipRich = {
          id: msg.id,
          kind: 'native',
          w: 0,
          h: 0,
          rtfBytes,
          htmlBytes,
          declared,
          chunks: [],
          received: 0,
          reqId: typeof msg.req_id === 'number' ? msg.req_id : null,
          timer: setTimeout(() => dropInboundClipRich(), 15_000),
        }
        return
      }
      if (
        msg.t === 'clipboard:img-end' ||
        msg.t === 'clipboard:html-end' ||
        msg.t === 'clipboard:native-end'
      ) {
        if (!inboundClipRich || inboundClipRich.id !== msg.id) return
        const rich = inboundClipRich
        clearTimeout(rich.timer)
        inboundClipRich = null
        if (rich.received !== rich.declared) {
          console.debug('[rc] clipboard rich stream incomplete; dropping')
          return
        }
        if (rich.kind === 'image') {
          const blob = new Blob(rich.chunks, { type: 'image/png' })
          finishInboundClipRich({ kind: 'image', blob, w: rich.w, h: rich.h }, rich.reqId)
        } else if (rich.kind === 'html') {
          // html — decode the combined bytes and split at the declared
          // html length (both halves are UTF-8 strings).
          void new Blob(rich.chunks).arrayBuffer().then((buf) => {
            const bytes = new Uint8Array(buf)
            const dec = new TextDecoder('utf-8')
            const html = dec.decode(bytes.subarray(0, rich.htmlBytes))
            const text = dec.decode(bytes.subarray(rich.htmlBytes))
            finishInboundClipRich({ kind: 'html', html, text }, rich.reqId)
          })
        } else {
          // native — split rtf ++ html ++ text at the declared lengths
          // (rtf is raw bytes; html/text are UTF-8 strings).
          void new Blob(rich.chunks).arrayBuffer().then((buf) => {
            const bytes = new Uint8Array(buf) as Uint8Array<ArrayBuffer>
            const dec = new TextDecoder('utf-8')
            const rtf = bytes.slice(0, rich.rtfBytes) as Uint8Array<ArrayBuffer>
            const html = dec.decode(bytes.subarray(rich.rtfBytes, rich.rtfBytes + rich.htmlBytes))
            const text = dec.decode(bytes.subarray(rich.rtfBytes + rich.htmlBytes))
            finishInboundClipRich({ kind: 'native', rtf, html, text }, rich.reqId)
          })
        }
        return
      }
      if (msg.t === 'clipboard:content') {
        const reqId = typeof msg.req_id === 'number' ? msg.req_id : null
        if (reqId == null) return
        const pending = pendingClipboardReads.get(reqId)
        if (!pending) return
        clearTimeout(pending.timer)
        pendingClipboardReads.delete(reqId)
        pendingClipboardReadChunks.delete(reqId)
        pending.resolve(typeof msg.text === 'string' ? msg.text : '')
      } else if (msg.t === 'clipboard:content-chunk') {
        // rc.44 — chunked read reply. The agent splits long clipboard
        // text into multiple envelopes, each carrying the same
        // `req_id`. Accumulate by req_id; resolve on `last: true`.
        const reqId = typeof msg.req_id === 'number' ? msg.req_id : null
        if (reqId == null) return
        const pending = pendingClipboardReads.get(reqId)
        if (!pending) return
        const chunk = typeof msg.text === 'string' ? msg.text : ''
        const acc = (pendingClipboardReadChunks.get(reqId) ?? '') + chunk
        // Defensive cap: don't let a buggy / malicious agent OOM us
        // by streaming endless chunks. The .length here is UTF-16
        // code-unit count, which is ≤ the UTF-8 byte length for any
        // input — so capping at CLIPBOARD_MAX_BYTES is conservative.
        if (acc.length > CLIPBOARD_MAX_BYTES) {
          clearTimeout(pending.timer)
          pendingClipboardReads.delete(reqId)
          pendingClipboardReadChunks.delete(reqId)
          pending.reject(
            new Error(`clipboard:content-chunk stream exceeded ${CLIPBOARD_MAX_BYTES}B cap`),
          )
          return
        }
        pendingClipboardReadChunks.set(reqId, acc)
        if (msg.last === true) {
          clearTimeout(pending.timer)
          pendingClipboardReads.delete(reqId)
          pendingClipboardReadChunks.delete(reqId)
          pending.resolve(acc)
        }
      } else if (msg.t === 'clipboard:error') {
        // v2 — a failed id-stamped write settles its ack waiter (the
        // deferred Ctrl+V flushes; pasting the old content beats
        // hanging the keystroke on a write that will never land).
        settleClipboardAck(msg.id)
        const reqId = typeof msg.req_id === 'number' ? msg.req_id : null
        if (reqId == null) return
        const rich = pendingClipboardRichReads.get(reqId)
        if (rich) {
          pendingClipboardRichReads.delete(reqId)
          rich.reject(new Error(msg.message || 'agent clipboard error'))
        }
        const pending = pendingClipboardReads.get(reqId)
        if (!pending) return
        clearTimeout(pending.timer)
        pendingClipboardReads.delete(reqId)
        pendingClipboardReadChunks.delete(reqId)
        pending.reject(new Error(msg.message || 'agent clipboard error'))
      }
    }

    attachCursorChannelHandlers(channels.cursor, peerGen)

    installRcHandlers()

    attachInputChannelHandlers(channels.input, channels.inputReliable, peerGen)

    attachControlChannelHandlers(channels.control, pc, peerGen)

    // Begin polling getStats() on a 500 ms cadence so the UI can show
    // live bitrate/fps/codec. Runs unconditionally while `pc` exists;
    // teardown() stops + clears it.
    startStatsPoll()

    // Resolve VP9-444 decode support before sending the request so
    // we only advertise `data-channel-vp9-444` when the browser can
    // actually decode it. The eager probe in the composable ctor
    // has likely already resolved by now, but await once more in
    // case `connect()` runs on first paint. Falling back silently
    // to webrtc when the user opted in but the browser lacks
    // support keeps the UX boring rather than broken.
    sessionDcTransport = null
    let preferredTransport: RcVideoTransport | null = null
    // rc.186 — set to 'yuv420' when we fall back from software-HEVC to VP9
    // so the fallback lands on VP9 profile 0 (hardware-decoded), overriding
    // the user's chroma choice for the fallback session only.
    let chromaOverride: string | null = null
    // P2 — the avc1 codec string the H.264-DC worker should configure with
    // (probe-ladder result); null when H.264-DC isn't in play.
    let h264DcCodec: string | null = null
    // P7 — true when the hevc-444 pick passed BOTH Rext gates (browser
    // probe + agent hevc_chroma); drives the worker codec override + the
    // chroma_pref field.
    let hevcRextPick = false
    // FR-77 P3b — the H.264 High 4:4:4 pick (both gates passed).
    let h264_444Pick = false
    viewerDecodeHw.value = null
    // FR-77 — cells whose decoder failed on real bytes for THIS device in
    // this browser build stay out of every rank and pick, across page loads
    // (the page-scoped `failedDcTransports` alone re-picked a proven-bad
    // decoder on the next visit). A 4:2:0 failure bans the transport; a
    // 4:4:4 failure only bans the 4:4:4 cell, since 4:2:0 on the same codec
    // is a different decoder path.
    const remembered = codecAgentId
      ? rememberedCellFailures(codecAgentId, globalThis.navigator?.userAgent ?? '')
      : new Set<string>()
    if (remembered.has('av1:yuv420')) failedDcTransports.add('data-channel-av1')
    if (remembered.has('hevc:yuv420')) failedDcTransports.add('data-channel-hevc')
    if (remembered.has('h264:yuv420')) failedDcTransports.add('data-channel-h264')
    if (remembered.has('vp9:yuv420')) failedDcTransports.add('data-channel-vp9-444')
    const hevc444Remembered = remembered.has('hevc:yuv444')
    const vp9_444Remembered = remembered.has('vp9:yuv444')
    const h264_444Remembered = remembered.has('h264:yuv444')
    if (videoTransport.value === 'auto') {
      // rc.190 (A3) — HW×HW auto-rank. A codec is only smooth when it's
      // hardware on BOTH ends (field: VP9 is SW-encoded on non-Intel
      // hosts; HEVC/AV1 can be SW-decoded on weak viewers). Cross the
      // agent's advertised encoders with this browser's MediaCapabilities
      // and pick the best pair; explicit user picks skip this entirely.
      const caps = agent?.value?.capabilities
      const [av1Hw, hevcHw, hevcDec, vp9Hw, vp9Dec, h264Hw, h264Codec, hevcRext, h264High444, vp9Dec420] = await Promise.all([
        probeAv1Hw(),
        probeHevcHw(),
        probeHevcDec(),
        probeVp9Hw(),
        probeVp9_444(),
        probeH264Hw(),
        probeH264Dc(),
        probeHevcRext(),
        probeH264High444(),
        probeVp9_420(),
      ])
      vp9_444Supported.value = vp9Dec
      hevcSupported.value = hevcDec
      hevcRextSupported.value = hevcRext
      h264High444Supported.value = h264High444 !== null
      // FR-77 — the agent's HEVC 4:4:4 cell, read through the one derivation
      // (new `video_cells` or the legacy `hevc_chroma`), never optimistic.
      const agentHevc444 = cellsFromCaps(caps).some(
        (c) => c.codec === 'hevc' && c.chroma.includes('yuv444'),
      )
      // FR-77 P3b — the H.264 4:4:4 cell (NVENC High 4:4:4) and a HARDWARE
      // VP9 4:4:4 cell (vp9_qsv profile 1), for the explicit-4:4:4 rungs.
      const cellsNow = cellsFromCaps(caps)
      const agentH264_444 = cellsNow.some((c) => c.codec === 'h264' && c.chroma.includes('yuv444'))
      const agentVp9Hw444 = cellsNow.some((c) => c.codec === 'vp9' && c.hw && c.chroma.includes('yuv444'))
      const pick = pickAutoTransport({
        chromaPref: vp9_444Remembered && vp9Chroma.value !== 'yuv420' ? 'auto' : vp9Chroma.value,
        agentHevc444: agentHevc444 && !hevc444Remembered,
        viewerHevcRext: hevcRext && !hevc444Remembered,
        agentH264_444: agentH264_444 && !h264_444Remembered,
        viewerH264High444: h264High444 !== null && !h264_444Remembered,
        agentVp9Hw444: agentVp9Hw444 && !vp9_444Remembered,
        agentTransports: caps?.transports ?? [],
        agentHwEncoders: caps?.hw_encoders ?? [],
        viewerAv1Hw: av1Hw && !failedDcTransports.has('data-channel-av1'),
        viewerHevcHw: hevcHw && !failedDcTransports.has('data-channel-hevc'),
        // The WebCodecs config probe — the contract the worker configures
        // against; MC (`hevcHw` above) alone diverges on Edge.
        viewerHevcDecodable: hevcDec,
        viewerVp9Hw: vp9Hw && !failedDcTransports.has('data-channel-vp9-444'),
        viewerVp9Decodable: vp9Dec && !failedDcTransports.has('data-channel-vp9-444'),
        // #2231 — profile 0 alone (Firefox) takes the VP9 DataChannel at 4:2:0
        // when the RTP track has no H.264 for it.
        viewerVp9_420Decodable: vp9Dec420 && !failedDcTransports.has('data-channel-vp9-444'),
        viewerRtpH264: allBrowserCaps.length === 0 || allBrowserCaps.includes('h264'),
        // P2— H.264-DC needs both the HW-smooth verdict AND an accepted
        // Annex-B avc1 config (the worker configures with the latter).
        viewerH264Hw: h264Hw && h264Codec !== null
          && !failedDcTransports.has('data-channel-h264'),
        // Sharper can upgrade the SW VP9 rung to full chroma - see the
        // chroma note on `pickAutoTransport`.
        priority: priority.value,
        // A session's verdict on the agent's software VP9: this page's live
        // one first (the caps may not have caught up yet), else the cell's.
        agentVp9SwSustainFps: liveVp9SwSustainFps
          ?? caps?.video_cells?.find((c) => c.codec === 'vp9' && c.backend === 'libvpx')?.sustain_fps,
      })
      preferredTransport = pick.transport
      chromaOverride = pick.chromaOverride
      if (pick.transport === 'data-channel-h264') {
        // FR-77 P3b — the High 4:4:4 pick configures the worker with the
        // High 4:4:4 string and sends chroma_pref yuv444.
        h264_444Pick = pick.chromaOverride === 'yuv444'
        h264DcCodec = h264_444Pick ? h264High444 : h264Codec
      }
      // FR-77 — the rank picked the HEVC Rext cell: the request carries
      // chroma_pref yuv444 exactly as an explicit hevc-444 pick would.
      if (pick.transport === 'data-channel-hevc' && pick.chromaOverride === 'yuv444') {
        hevcRextPick = true
      }
      viewerDecodeHw.value =
        pick.transport === 'data-channel-av1'
          ? av1Hw
          : pick.transport === 'data-channel-hevc'
            ? hevcHw
            : pick.transport === 'data-channel-vp9-444'
              ? // Profile 1 has no fixed-function decode anywhere - claiming
                // `dec HW` on a 4:4:4 pick would make the badge lie, which is
                // the exact thing rc.87's real-encoder plumbing exists to stop.
                pick.chromaOverride === 'yuv444'
                ? false
                : vp9Hw
              : pick.transport === 'data-channel-h264'
                ? (h264_444Pick ? false : h264Hw)
                : null
      console.info(`[rc] auto transport → ${pick.transport ?? 'webrtc'} (${pick.reason})`)
    } else if (videoTransport.value === 'data-channel-h264') {
      // P2 — explicit H.264 pick. Prefer the DC + WebCodecs pipeline when
      // BOTH ends support it: the agent must advertise the transport (old
      // agents don't → the legacy RTP track + <video> is exactly what they
      // will send), and this browser must accept a description-less
      // Annex-B avc1 config (probe ladder). On either miss we stay on the
      // RTP path silently — same behaviour as before P2.
      const h264Caps = agent?.value?.capabilities
      const agentHasH264Dc = (h264Caps?.transports ?? []).includes('data-channel-h264')
      const codec = agentHasH264Dc ? await probeH264Dc() : null
      if (agentHasH264Dc && codec && !failedDcTransports.has('data-channel-h264')) {
        preferredTransport = 'data-channel-h264'
        h264DcCodec = codec
        viewerDecodeHw.value = await probeH264Hw()
        // FR-77 P3b — explicit 4:4:4 (or Sharper on chroma Auto) on H.264:
        // High 4:4:4 Predictive when this browser's VideoDecoder accepts the
        // string AND the agent opened the cell. Either missing → the normal
        // 4:2:0 session, said so in the console.
        if (
          resolveChroma(vp9Chroma.value, priority.value, true) === 'yuv444'
          && !h264_444Remembered
        ) {
          const high444 = await probeH264High444()
          h264High444Supported.value = high444 !== null
          const agent444 = cellsFromCaps(h264Caps).some(
            (c) => c.codec === 'h264' && c.chroma.includes('yuv444'),
          )
          if (high444 && agent444) {
            h264DcCodec = high444
            h264_444Pick = true
            viewerDecodeHw.value = false
          } else {
            console.info(
              high444
                ? '[rc] H.264 4:4:4 dropped — the agent has no H.264 4:4:4 cell (non-NVENC host / older agent). Running H.264 4:2:0.'
                : '[rc] H.264 4:4:4 dropped — this browser lacks WebCodecs High 4:4:4 decode. Running H.264 4:2:0.',
            )
          }
        }
      } else if (failedDcTransports.has('data-channel-h264')) {
        console.info(
          '[rc] data-channel-h264 dropped — its decoder failed on real bytes earlier this page. Falling back to the RTP track.',
        )
      } else {
        console.info(
          agentHasH264Dc
            ? '[rc] data-channel-h264 dropped — WebCodecs Annex-B avc1 decode unsupported here. Falling back to the RTP track.'
            : '[rc] data-channel-h264 not advertised by this agent — using the legacy RTP track.',
        )
      }
    } else if (videoTransport.value === 'data-channel-av1') {
      // rc.190 — explicit AV1 pick. Chromium always has dav1d SW decode,
      // so gate only on decodability; the badge surfaces HW vs SW truth.
      const decodable = av1Supported.value || (await probeAv1Dec())
      av1Supported.value = decodable
      if (decodable && !failedDcTransports.has('data-channel-av1')) {
        preferredTransport = 'data-channel-av1'
        viewerDecodeHw.value = await isAv1HwDecodeSupported()
      } else if (failedDcTransports.has('data-channel-av1')) {
        console.info(
          '[rc] data-channel-av1 dropped — its decoder failed on real bytes earlier this page. Falling back to webrtc.',
        )
      } else {
        console.info(
          '[rc] preferred_transport=data-channel-av1 dropped — WebCodecs AV1 decode unsupported here. Falling back to webrtc.',
        )
      }
    } else if (videoTransport.value === 'data-channel-vp9-444') {
      const supported = vp9_444Supported.value || (await probeVp9_444())
      vp9_444Supported.value = supported
      // #2231 — profile 0 only (Firefox): the DataChannel still runs, at 4:2:0.
      const profile0Only = !supported && (await probeVp9_420())
      if ((supported || profile0Only) && !failedDcTransports.has('data-channel-vp9-444')) {
        preferredTransport = 'data-channel-vp9-444'
        viewerDecodeHw.value = await isVp9HwDecodeSupported()
        // FR-77 — chroma "Auto" on an explicit VP9 pick follows the Priority
        // dial (it used to send nothing, which the agent reads as profile 1);
        // a remembered profile-1 decode failure pins 4:2:0, and so does a
        // browser that decodes only profile 0.
        if (vp9_444Remembered || profile0Only) {
          chromaOverride = 'yuv420'
        } else if (vp9Chroma.value === 'auto') {
          chromaOverride = resolveChroma('auto', priority.value, true)
        }
        if ((chromaOverride ?? vp9Chroma.value) === 'yuv444') {
          // Profile 1 has no fixed-function decode anywhere.
          viewerDecodeHw.value = false
        }
      } else if (failedDcTransports.has('data-channel-vp9-444')) {
        console.info(
          '[rc] data-channel-vp9-444 dropped — its decoder failed on real bytes earlier this page. Falling back to webrtc.',
        )
      } else {
        console.info(
          '[rc] preferred_transport=data-channel-vp9-444 dropped — VideoDecoder.isConfigSupported(vp09.01.10.08) returned false. Falling back to webrtc.',
        )
      }
    } else if (videoTransport.value === 'data-channel-hevc') {
      // rc.78 — HEVC over DataChannel (Option B). rc.186 — require
      // HARDWARE + real-time-smooth decode, not just "decodable":
      // `isConfigSupported` returns true even for software / too-slow HEVC,
      // and a weak iGPU then hangs at 1080p+/40fps (field: Iris Xe backs up
      // → keyframe spiral → 1-2 s hang, while VP9 4:2:0 is smooth on the
      // same device). `isHevcHwDecodeSupported()` gates on MediaCapabilities
      // `smooth` + `powerEfficient`. On failure we fall back to VP9 4:2:0
      // (profile 0 = universal fixed-function HW decode) — NOT VP9-444
      // (profile 1), which is ALSO software-decoded and would hang too.
      const decodable = hevcSupported.value || (await probeHevcDec())
      hevcSupported.value = decodable
      const hwSmooth = decodable
        && !failedDcTransports.has('data-channel-hevc')
        && (await probeHevcHw())
      if (hwSmooth) {
        preferredTransport = 'data-channel-hevc'
        viewerDecodeHw.value = true
        // P7 — the hevc-444 pick (chroma yuv444 on the HEVC transport):
        // honour it only when BOTH ends do Rext — this browser's probe AND
        // the agent's advertised hevc_chroma. Either missing → silently run
        // the normal 4:2:0 HEVC session (no chroma_pref sent).
        // FR-77 — chroma "Auto" on an explicit HEVC pick follows the Priority
        // dial (Sharper ⇒ try Rext); a remembered Rext decode failure keeps
        // the session on 4:2:0 without re-trying the broken cell.
        if (
          resolveChroma(vp9Chroma.value, priority.value, true) === 'yuv444'
          && !hevc444Remembered
        ) {
          const rext = hevcRextSupported.value || (await probeHevcRext())
          hevcRextSupported.value = rext
          const agentRext = cellsFromCaps(agent?.value?.capabilities).some(
            (c) => c.codec === 'hevc' && c.chroma.includes('yuv444'),
          )
          if (rext && agentRext) {
            hevcRextPick = true
          } else {
            console.info(
              rext
                ? '[rc] HEVC 4:4:4 dropped — agent does not advertise hevc_chroma yuv444 (non-nvenc host / older agent). Running HEVC 4:2:0.'
                : '[rc] HEVC 4:4:4 dropped — this browser lacks WebCodecs Rext decode (Chrome ≥137 + NV driver ≥572.16, or Intel Gen11+). Running HEVC 4:2:0.',
            )
          }
        }
      } else {
        const profile1 = vp9_444Supported.value || (await probeVp9_444())
        vp9_444Supported.value = profile1
        // #2231 — this fallback always runs at 4:2:0, so profile 0 is enough.
        const vp9Ok = profile1 || (await probeVp9_420())
        const fallback = vp9Ok && !failedDcTransports.has('data-channel-vp9-444')
        if (fallback) {
          console.info(
            decodable
              ? '[rc] data-channel-hevc dropped — HEVC decode is software / not real-time-smooth here (MediaCapabilities.smooth/powerEfficient). Falling back to VP9 4:2:0 (hardware).'
              : '[rc] data-channel-hevc dropped — HEVC decode unsupported. Falling back to VP9 4:2:0.',
          )
          preferredTransport = 'data-channel-vp9-444'
          // Force 4:2:0 (VP9 profile 0, hardware-decoded); 4:4:4 (profile 1)
          // would be software again and defeat the fallback.
          chromaOverride = 'yuv420'
          viewerDecodeHw.value = await isVp9HwDecodeSupported()
        } else {
          console.info(
            '[rc] data-channel-hevc dropped + VP9 also unsupported. Falling back to webrtc.',
          )
        }
      }
    }

    // #1631 - the decode probes above suspend too. Nothing else does between
    // here and the request send, so this one check guards both the DC/worker
    // start (which would otherwise open a channel on a NEWER attempt's peer,
    // `pc` being shared) and the `rc:session.request` itself.
    if (gen !== connectGen) return

    // FR-17 — per-chunk framing is negotiated, never assumed: only when
    // the agent advertised `chunk-framing` AND this session actually uses
    // a DataChannel transport (the RTP track has no chunks to frame).
    // Resolved HERE, immediately before the worker starts, because the
    // `init-canvas` below carries it — the parse side must not be armed
    // ahead of the request side.
    const agentVideoCaps = agent?.value?.capabilities?.video ?? []
    const agentInputCaps = agent?.value?.capabilities?.input ?? []
    sessionChunkFraming =
      preferredTransport !== null
      && agentVideoCaps.includes('chunk-framing')
    sessionDcFec =
      sessionChunkFraming && agentVideoCaps.includes('dc-fec')
    sessionLosslessTiles =
      preferredTransport !== null && agentVideoCaps.includes('lossless-tiles')
    sessionFrameTelemetry =
      preferredTransport !== null && agentVideoCaps.includes('frame-telemetry')
    sessionCursorClip = agentInputCaps.includes('cursor-clip')
    // FR-16 L4 — the same rule for the bench probe: on only when the agent
    // will answer it, decided before any worker is told.
    sessionBenchMode = benchSessionMode(storedBenchMode(), agent?.value?.capabilities?.video)
    sessionBench = sessionBenchMode !== null
    // FR-131 P2 (upstream FR-135 R1) — on every session, off only under this
    // browser's kill switch.
    sessionDecodeRecover = storedDecodeRecover()
    if (!sessionDecodeRecover) {
      console.info('[rc] decode recovery: off this session (meshharbor-rc-decode-recover=0) - a decode error stops the path and the watchdog re-creates the session (FR-131 P2)')
    }
    if (sessionBenchMode === 'probe') {
      console.info('[rc] bench mode: the agent advertised `bench`; probing once the input channel opens (FR-16 L4)')
    } else if (sessionBenchMode === 'target') {
      console.info('[rc] bench mode: target — probing with pointer moves onto the host\'s `meshharbord probe-target` window (FR-16 L4)')
    }

    // Everything above this point - the local-relay probe and the
    // browser's MediaCapabilities decode probes - runs before a single
    // byte goes to the server, and on a cold profile the probes are not
    // free.
    markConnect('probes_ready')

    // If we're advertising the data-channel transport, open the DC +
    // worker NOW so the channel lands in the SDP offer. The agent
    // will only actually pump bytes through it when its caps include
    // the same transport, so opening it speculatively is harmless on
    // older agents (they ignore the channel entirely).
    let dcWorker: Worker | null = null
    if (preferredTransport === 'data-channel-vp9-444') {
      dcWorker = startVp9_444Path(chromaOverride === 'yuv420' ? 'vp09.00.10.08' : undefined)
    } else if (preferredTransport === 'data-channel-hevc') {
      dcWorker = startHevcPath(hevcRextPick ? HEVC_REXT_CODEC_STRING : undefined)
    } else if (preferredTransport === 'data-channel-av1') {
      dcWorker = startVp9_444Path(AV1_CODEC_STRING)
    } else if (preferredTransport === 'data-channel-h264') {
      dcWorker = startVp9_444Path(h264DcCodec ?? H264_DC_CODEC_CANDIDATES[0])
    }
    if (preferredTransport !== null && dcWorker === null) {
      // Never ask the host to stream over a DC transport whose worker failed
      // to construct or create its DataChannel — fall back cleanly to RTP.
      console.warn(`[rc] ${preferredTransport} worker startup failed — falling back to webrtc RTP`)
      failedDcTransports.add(preferredTransport)
      preferredTransport = null
      sessionChunkFraming = false
      sessionDcFec = false
      sessionLosslessTiles = false
      sessionFrameTelemetry = false
    }
    const browserExtensionCaps: string[] = ['ext:cursor-clip']
    if (preferredTransport !== null) {
      browserExtensionCaps.push('ext:dc-fec', 'ext:frame-telemetry')
      if (typeof DecompressionStream === 'function') {
        browserExtensionCaps.push('ext:lossless-tiles')
      }
    }
    for (const extCap of browserExtensionCaps) {
      if (!browserCaps.includes(extCap)) browserCaps.push(extCap)
    }
    standbyRequestTemplate = {
      agentId,
      permissions: silentMonitor
        ? 'VIEW|INPUT'
        : sharedMode
          ? permissions
          : withPrivacyAsked(permissions, agent?.value?.id === agentId ? agent.value.capabilities : undefined),
      browserCaps: [...browserCaps],
      preferredTransport,
      chromaOverride,
      hevcRextPick,
      h264_444Pick,
      h264DcCodec,
      silentMonitor,
      audioEnabled: sharedMode ? false : audioEnabled.value,
    }

    // Kick off the rc:* handshake. browser_caps lets the agent pick
    // the best codec on its end (Phase 2 commit 2B.2 wires the
    // intersection logic + SDP munging on the agent side).
    // preferred_transport (Phase Y.3) hints which transport the
    // browser would like to use; the agent honours it only if its
    // own AgentCaps.transports contains the same entry, otherwise
    // falls back to the legacy WebRTC video track silently.
    // FR-99 P1c — PRIVACY is asked for only when THIS device serves it: the
    // page's agent, and only if it is the one being asked (a device switch
    // can race the request).
    const askedCaps = agent?.value?.id === agentId ? agent.value.capabilities : undefined
    // FR-52 P4e — an EXTERNAL session asks with its own frame: the device by
    // connect code and the verified login it spends — never an agent id, and
    // with no `local_relay` or `override_reason` to carry (F4). Everything
    // after this point (transport, chroma, framing, audio) means the same in
    // both frames. An outsider's page reads no device row, so it has no caps
    // to ask PRIVACY on, and an outsider is never granted it anyway (FR-52
    // decision 13: the server strips it, and so does the device). Its grant
    // is what it asked, under the org's ceiling.
    const requestPayload: Record<string, unknown> =
      externalMode && externalAuth
        ? {
            t: 'rc:extauth.session',
            connect_code: externalAuth.connectCode,
            attempt_id: externalAuth.attemptId,
            permissions,
            browser_caps: browserCaps,
            // FR-115 P3b — whose session slots it takes, when chosen.
            ...(externalAuth.chargeOrg ? { charge_org: externalAuth.chargeOrg } : {}),
          }
        : {
            t: 'rc:session.request',
            agent_id: agentId,
            permissions: silentMonitor
              ? 'VIEW|INPUT'
              : sharedMode
                ? permissions
                : withPrivacyAsked(permissions, askedCaps),
            ...(sharedMode && !silentMonitor ? { share_grant_id: opts?.shareGrantId?.() } : {}),
            ...(silentMonitor
              ? {
                  silent_monitor: true,
                  ...(opts?.monitorTargetSessionId?.()
                    ? { monitor_target_session_id: opts.monitorTargetSessionId() }
                    : {}),
                }
              : {}),
            browser_caps: browserCaps,
          }
    // loopback-TURN corp-relay (Phase 2): forward the probed descriptor so the
    // Hub adds `turn:{overlay_ip}:{turn_port}` to the REMOTE agent's ICE servers
    // — it reaches that TURN over the overlay (WFP-permitted). Absent → the Hub
    // pushes nothing extra, so old servers/agents are unaffected.
    // FR-121 — never waited for: the request goes when the socket and the
    // TURN credentials are ready, and a descriptor found later rides the
    // offer instead (the hub settles the zone route there).
    sessionLocalRelay = localRelayState.desc
    sessionLocalRelayProbe = localRelayProbe
    requestCarriedLocalRelay = !!localRelayState.desc
    if (localRelayState.desc) {
      requestPayload.local_relay = localRelayState.desc
    }
    if (
      !externalMode &&
      !silentMonitor &&
      isRcInitialResolutionOptEnabled() &&
      !shouldSuppressFitForDisplayMatch()
    ) {
      const initRes = initialResolutionWireField(resolution.value)
      if (initRes) {
        requestPayload.initial_resolution = initRes
      }
    }
    // FR-130 — a redial of a held session names it, so the server ends it
    // before its capacity gate: a held session never costs its own viewer the
    // slot. Absent on every other request, as before (spec §4.4).
    if (!externalMode && !sharedMode && replacesId && /^[0-9a-f]{24}$/.test(replacesId)) {
      requestPayload.replaces = replacesId
    }
    // FR-141 — auto-continuation after a graceful target restart/update: carry
    // the prior session id for up to 120 s so the server + target daemon can
    // verify continuity and skip re-prompting consent/2FA.
    if (
      !externalMode
      && !sharedMode
      && continuesFromId
      && Date.now() < continuesUntilMs
      && /^[0-9a-f]{24}$/.test(continuesFromId)
    ) {
      requestPayload.continues_from = continuesFromId
    } else if (continuesFromId && Date.now() >= continuesUntilMs) {
      clearRestartContinuity()
    }
    sessionDcTransport = preferredTransport
    // FR-77 — which chroma cell this session runs in (mirrors the chroma_pref
    // logic below; an unstated VP9 chroma is profile 1 on the agent).
    sessionCellChroma =
      preferredTransport === 'data-channel-vp9-444'
        ? (chromaOverride ?? (vp9Chroma.value !== 'auto' ? vp9Chroma.value : 'yuv444')) === 'yuv444'
          ? 'yuv444'
          : 'yuv420'
        : preferredTransport === 'data-channel-hevc' && hevcRextPick
          ? 'yuv444'
          : preferredTransport === 'data-channel-h264' && h264_444Pick
            ? 'yuv444'
            : 'yuv420'
    if (preferredTransport) {
      requestPayload.preferred_transport = preferredTransport
      // rc.62 — chroma_pref is only meaningful on the
      // data-channel-vp9-444 transport (rc.190 narrowed the send to it —
      // HEVC/AV1 sessions are 4:2:0 by construction and ignore it). Omit
      // when the user picks `'auto'` (= let agent decide via its env
      // var). rc.186 — a `chromaOverride` (from the software-HEVC → VP9
      // 4:2:0 fallback OR the rc.190 auto-rank) wins unconditionally so
      // the pick lands on the hardware-decoded profile 0 even if the
      // user left chroma on 'auto' or '4:4:4'.
      if (preferredTransport === 'data-channel-vp9-444') {
        if (chromaOverride) {
          requestPayload.chroma_pref = chromaOverride
        } else if (vp9Chroma.value !== 'auto') {
          requestPayload.chroma_pref = vp9Chroma.value
        }
      }
      // P7 — the HEVC transport now honours chroma_pref too (Rext 4:4:4 via
      // hevc_nvenc). Sent ONLY when both ends passed the Rext gate above;
      // older agents ignore the field entirely.
      if (preferredTransport === 'data-channel-hevc' && hevcRextPick) {
        requestPayload.chroma_pref = 'yuv444'
      }
      // FR-77 P3b — the H.264 transport honours chroma_pref too (High 4:4:4
      // via h264_nvenc); sent only when both gates passed above.
      if (preferredTransport === 'data-channel-h264' && h264_444Pick) {
        requestPayload.chroma_pref = 'yuv444'
      }
      // FR-17 — ask the agent to prefix every `video-bytes` message with
      // {frame_seq, chunk_idx, chunk_count}. Sent only when the agent's
      // caps say it understands the field; a pre-FR-17 agent would ignore
      // it via `#[serde(default)]` anyway, but not sending it keeps the
      // request wire identical for the fleet that can't use it.
      if (sessionChunkFraming) {
        requestPayload.chunk_framing = true
      }
    }
    // Opt-in host audio → `audio_enabled: true` (omitted when off so
    // pre-audio agents/servers keep the silent-by-default behaviour via
    // `#[serde(default)]`). Field name locked by a unit test on
    // `audioRequestFields`.
    Object.assign(requestPayload, audioRequestFields(sharedMode ? false : audioEnabled.value))
    // Phase 5 — admin break-glass. A non-empty reason asks the server to skip
    // consent; it's honoured ONLY if the server validates the caller as an
    // ADMINISTRATOR who isn't the owner (a non-admin's value is ignored). One-
    // shot: cleared after send so a later normal Connect isn't a silent force.
    if (overrideReason.value.trim() && !externalMode && !sharedMode) {
      requestPayload.override_reason = overrideReason.value.trim()
    }
    // FR-129 - the device checks it; the server only relays it. A share or an
    // external login carries none (the device refuses those outright).
    if (twoFactorCode.value && !externalMode && !sharedMode) {
      requestPayload.two_factor_code = twoFactorCode.value
    }
    // #1631 - a request we abandoned to this same agent may still be
    // answered, and that answer is now OURS: the hub coalesces a same-socket,
    // same-agent request onto the live session. Stop the terminator first.
    abandonedRequests.disarm(agentId)
    // FR-100 P2a — whether this attempt's offer asks the device to sign its
    // answer, decided for the agent this request names. P2b — and, when it
    // asks, this browser's key starts loading now, while consent runs.
    peerAuthPlan = planPeerAuth(agentId)
    peerAuthKey = peerAuthPlan
      ? controllerKeyFor(peerAuthPlan.userId, indexedDbKeyBackend())
      : null
    ws.sendRaw(requestPayload)
    requestSent = true
    markConnect('request_sent')
    overrideReason.value = ''
    twoFactorCode.value = ''
    // Abandon-and-retry if the server never answers the request (WS
    // died mid-send, pod restart, ...). Cleared by rc:session.created.
    armSignalingTimeout()
  }

  /**
   * FR-52 P4e — start an EXTERNAL session on `auth`, the login the `/connect`
   * page just completed. Only on an instance created with `{ external: true }`.
   *
   * The login is spent by this one session: when it ends, its key is zeroed
   * and another session needs the password again. System audio rides the
   * grant (`AUDIO`) for an outsider, so asking for it is asking for the bit.
   */
  async function connectExternal(auth: ExternalSessionAuth) {
    if (!externalMode) throw new Error('connectExternal on a viewer that is not external')
    if (phase.value !== 'idle' && phase.value !== 'closed' && phase.value !== 'error') return
    forgetExternalAuth()
    externalAuth = auth
    const permissions = `VIEW | INPUT | CLIPBOARD | FILES${audioEnabled.value ? ' | AUDIO' : ''}`
    return connect(`ext:${auth.connectCode}`, permissions, false, undefined)
  }

  function disconnect() {
    // #1631 - read BEFORE the resets below. A request that went out and was
    // never answered (still `requesting`, or `reconnecting` after its
    // timeout) will be answered by a create this composable no longer sees
    // once removeRcHandlers() runs; the module-level registry releases it.
    const abandonedAgentId =
      (phase.value === 'requesting' || phase.value === 'reconnecting')
      && requestSent
      && !sessionId.value
        ? (lastConnectArgs?.agentId ?? null)
        : null
    requestSent = false
    // FR-130 — the person's own hangup ends a hold, and replaces nothing.
    endHold('controller_hangup')
    replacesId = null
    clearRestartContinuity()
    // Operator-initiated teardown must override any pending
    // reconnect timer; otherwise a reconnect could fire after the
    // user already dismissed the viewer, racing the WS rc:terminate
    // we just sent.
    cancelReconnect()
    // FR-22 - an attempt the operator cancelled mid-connect still has a
    // story: which step it was waiting on when they gave up is the same
    // evidence a timeout would have produced.
    logConnectTiming('closed')
    lastConnectArgs = null
    // FR-52 P4e — the operator hung up: the login's key goes with the session.
    forgetExternalAuth()
    // FR-129 — and so does a two-factor code that never went out.
    twoFactorCode.value = ''
    // End of this agent's session: later picker changes are global-only
    // until the next connect() names an agent again.
    codecAgentId = null
    codecUserPickedThisSession = false
    if (sessionId.value && pc) {
      ws.sendRaw({
        t: 'rc:terminate',
        session_id: sessionId.value,
        reason: 'controller_hangup',
      })
    }
    if (abandonedAgentId !== null) abandonedRequests.arm(abandonedAgentId)
    phase.value = 'closed'
    disconnectGeneration += 1
    settleAllFileTransfersOnDisconnect('disconnected by operator')
    teardown()
    removeRcHandlers()
  }

  onBeforeUnmount(() => {
    disconnect()
    // FR-22 part 4 - disconnect() released the recorder and its listener,
    // but a view that unmounts with no attempt live never armed one; this
    // is the belt for the DC-never-opened class below.
    disarmVisibilityTiming()
    // Defensive — disconnect() closes the DC which stops the triggers
    // via onclose, but a DC that never opened has no onclose to fire.
    stopClipboardSyncTriggers()
  })

  /**
   * Attach mouse/keyboard/wheel listeners to a surface element (typically
   * the video container). Coordinates sent to the agent are normalised in
   * `[0,1]` per the architecture doc §6, so the agent can resolve them
   * against its current resolution.
   *
   * `options.onFilesPasted` is called when the operator hits Ctrl+V over
   * the viewer with files in their OS clipboard. The composable defers
   * the Ctrl+V keystroke until the `paste` event fires (a fraction of a
   * millisecond later) and decides: files → call onFilesPasted, no
   * keystroke forwarded; text → mirror to host clipboard via existing
   * `setAgentClipboard` + emit deferred Ctrl+V; empty → emit deferred
   * Ctrl+V as a fallback.
   *
   * Returns a detach function the caller should invoke before unmounting.
   */
  function attachInput(
    surface: HTMLElement,
    options?: {
      onFilesPasted?: (files: File[]) => void
      /** Element to focus on pointerenter to steal focus from left-
       *  panel nav-drawer items / page buttons. Should have
       *  `tabindex="-1"` so it doesn't enter the Tab order but
       *  accepts programmatic `.focus()`. Field bug rc.17: clicking a
       *  Dashboard / Rooms / Files nav item then connecting to the
       *  viewer left that `<v-list-item>` focused; the first Enter /
       *  Space pressed over the viewer fired Vuetify's keyboard-
       *  activation `@click` and navigated away. */
      focusAnchor?: HTMLElement
      /** Called after a Ctrl+C-over-viewer auto-mirror attempt.
       *  `ok === true`  → text written to `navigator.clipboard` OK.
       *  `ok === false` → browser refused `writeText` (no permission /
       *  no user-gesture chain); caller shows a snackbar with the
       *  text + a manual Copy button so the operator can still get
       *  the content. */
      onClipboardMirrored?: (text: string, ok: boolean) => void
      /** FR-111 — a two-finger pinch on the stage: zoom the viewer's own
       *  picture by `factor` around the client point (`cx`, `cy`). Nothing is
       *  sent to the host. */
      onPinchZoom?: (factor: number, cx: number, cy: number) => void
      /** FR-111 decision 4 — two fingers moving together in direct mode, by
       *  (`dx`, `dy`) px (positive scrolls down/right). The view returns true
       *  when it consumed them, panning a picture larger than the stage; only
       *  otherwise do they scroll the host. */
      onTwoFingerScroll?: (dx: number, dy: number) => boolean
    }
  ): () => void {
    // Locate the <video> once, fall back gracefully if the layout changes.
    const findVideo = () =>
      (surface.querySelector('video') as HTMLVideoElement | null) ??
      (surface.firstElementChild as HTMLVideoElement | null)
    const clamp01 = (n: number) => Math.min(Math.max(n, 0), 1)
    // FR-16 L4 — the bench sampler finds the `<video>` in here.
    benchSurface = surface
    // FR-109 — and Pointer Lock locks it.
    relativeSurface = surface
    // FR-109 P3 — the auto-switch's kill switch, read once per attach.
    try {
      relativeAutoOff = relativeAutoSwitchedOff(globalThis.localStorage)
    } catch {
      relativeAutoOff = false
    }
    relativeAutoSuppressed = false
    swallowedButton = null

    /**
     * Returns [0,1]-normalised coordinates relative to the *visible video
     * content* — not the outer .video-frame. The `<video>` uses
     * `object-fit: contain`, which letterboxes the stream when the display
     * aspect ratio differs from the source (e.g. 2560x1600 viewport showing
     * a 3840x2160 agent). Without this correction, clicks land at the wrong
     * pixel on the remote, and clicks in the letterbox bars get clamped to
     * the edge instead of being ignored.
     */
    // rc.57 — mouse-offset diagnostic counter. Logs the first 50
    // pointer-derived normalisation calls of THIS session at INFO
    // level so we can verify that the browser-side intrinsic dims
    // (videoElement.videoWidth/Height after the agent's auto-downscale
    // rebuild) match what the agent expects. The Crystal-Clear-OFF
    // H.264 path on WINHOST-A still mis-positions and we suspect a
    // race between the SDP-advertised native dims (1920×1200) and
    // the actual first frame (1280×800 post-downscale) — this log
    // captures intrinsicW/H + renderRect + computed norm so a single
    // session reproduces the bug AND surfaces the root cause.
    //
    // Counter is closure-scoped to `attachInput`, so it naturally
    // resets per-session (each remote-control mount is a new
    // attachInput call). NO process-global state.
    const MOUSE_OFFSET_DIAG_LIMIT = 50
    let mouseOffsetDiagCount = 0

    function normalisedXY(
      ev: PointerEvent | MouseEvent | WheelEvent,
    ): { x: number; y: number; insideVideo: boolean } {
      const video = findVideo()
      // VP9-444 mode: the `<video>` is hidden + unfed (the agent's
      // pump routed encoded frames to the `video-bytes` DC instead of
      // the WebRTC track), so `video.videoWidth` is 0. The visible
      // surface is the `<canvas>` painted by rc-vp9-444-worker, and
      // its intrinsic dimensions (the agent's encode resolution) are
      // already cached in `mediaIntrinsicW/H` from the worker's
      // `first-frame` message. Use that instead — without it the
      // letterbox math hits divide-by-zero and every pointer event
      // gets mapped to NaN, dropping all clicks/moves silently.
      // Same shape applies to the WebCodecs render path (the canvas
      // there also reports via `first-frame`), but in that path the
      // `<video>` is also fed the RTP track so videoWidth is non-zero
      // anyway — falling through to the canvas path is harmless.
      // rc.95 — HEVC-over-DC is a canvas path too (rc-hevc-worker reports
      // dims via `first-frame` → mediaIntrinsicW/H). It was MISSING here,
      // so HEVC sessions mapped input against the now-hidden `<video>`'s
      // videoWidth=0 (the sibling of the RemoteControl.vue `<video>`
      // v-show omission that black-screened HEVC). Include it.
      const useCanvasDims =
        vp9_444Active.value || webcodecsActive.value || hevcActive.value
      const intrinsicW = useCanvasDims
        ? mediaIntrinsicW.value
        : (video?.videoWidth ?? 0)
      const intrinsicH = useCanvasDims
        ? mediaIntrinsicH.value
        : (video?.videoHeight ?? 0)
      // In `original` / `custom` scale modes the surface element is
      // sized to its own intrinsic pixels (× custom scale) — there's
      // no letterboxing inside it, so map directly against its
      // bounding rect. In `adaptive` mode the element fills the stage
      // and `object-fit: contain` letterboxes internally, so we need
      // the stage rect + aspect-ratio math.
      //
      // Pick the live render surface for the direct-bounding-rect
      // path: video in legacy mode, canvas in VP9-444 / WebCodecs
      // modes. (The `<video>` is `display: none` in the latter two,
      // so getBoundingClientRect() would report a zero rect.)
      const renderEl: HTMLElement | null = useCanvasDims
        ? (surface.querySelector('canvas.remote-video') as HTMLElement | null)
        : video

      let result: { x: number; y: number; insideVideo: boolean }
      let path: 'direct' | 'letterbox'
      let renderRect: DOMRect | null = null
      let frameRect: DOMRect | null = null

      if (scaleMode.value !== 'adaptive' && renderEl) {
        renderRect = renderEl.getBoundingClientRect()
        result = directVideoNormalise(
          ev.clientX, ev.clientY,
          { left: renderRect.left, top: renderRect.top, width: renderRect.width, height: renderRect.height },
        )
        path = 'direct'
      } else {
        frameRect = surface.getBoundingClientRect()
        result = letterboxedNormalise(
          ev.clientX, ev.clientY,
          { left: frameRect.left, top: frameRect.top, width: frameRect.width, height: frameRect.height },
          intrinsicW, intrinsicH,
        )
        path = 'letterbox'
      }

      // rc.57 — diagnostic dump (first 50 events of this session). Search
      // browser console for `[rc] mouse-offset diag` to triage misposition
      // reports. Compare `intrinsicW/H` against the agent log's reported
      // capture width/height; mismatch identifies the auto-downscale race.
      if (mouseOffsetDiagCount < MOUSE_OFFSET_DIAG_LIMIT) {
        const seq = mouseOffsetDiagCount++
        // rc.101 — log the canvas's ACTUAL rendered rect. `renderRect` is
        // only computed in the direct (non-letterbox) path; in adaptive
        // letterbox mode it's null. If `canvasRectW/H` reads the backing-
        // store size (e.g. 2560×1600) instead of the frame size, the canvas
        // isn't constrained to its container → CSS sizing bug (the rc.101
        // overflow symptom on NEO16). When constrained it should equal the
        // frame box (object-fit letterboxes the bitmap inside it).
        const elRect = renderEl?.getBoundingClientRect() ?? null
        console.info('[rc] mouse-offset diag', {
          seq,
          path,
          scaleMode: scaleMode.value,
          useCanvasDims,
          videoWidth: video?.videoWidth ?? 0,
          videoHeight: video?.videoHeight ?? 0,
          mediaIntrinsicW: mediaIntrinsicW.value,
          mediaIntrinsicH: mediaIntrinsicH.value,
          intrinsicW,
          intrinsicH,
          vp9_444Active: vp9_444Active.value,
          webcodecsActive: webcodecsActive.value,
          hevcActive: hevcActive.value,
          renderElTag: renderEl?.tagName ?? null,
          renderRectW: renderRect?.width ?? null,
          renderRectH: renderRect?.height ?? null,
          canvasRectW: elRect ? Math.round(elRect.width) : null,
          canvasRectH: elRect ? Math.round(elRect.height) : null,
          frameRectW: frameRect?.width ?? null,
          frameRectH: frameRect?.height ?? null,
          clientX: Math.round(ev.clientX),
          clientY: Math.round(ev.clientY),
          computedX: Number(result.x.toFixed(4)),
          computedY: Number(result.y.toFixed(4)),
          insideVideo: result.insideVideo,
        })
      }

      return result
    }

    /** W3C Pointer Events delivers chorded button transitions (e.g. pressing
     *  right mouse while holding left) through `pointermove.buttons` rather
     *  than separate pointerdown/pointerup events. Reconcile the bitmask. */
    const POINTER_BUTTON_BITS: ReadonlyArray<readonly [number, 'left' | 'right' | 'middle' | 'back' | 'forward']> = [
      [1, 'left'],
      [2, 'right'],
      [4, 'middle'],
      [8, 'back'],
      [16, 'forward'],
    ]
    function reconcileChordedButtons(ev: PointerEvent, x: number, y: number) {
      if (ev.pointerType === 'touch') return
      const mask = ev.buttons
      if (mask === 0 && !heldInputs.hasAnyButton()) return
      for (const [bit, btn] of POINTER_BUTTON_BITS) {
        const isDown = (mask & bit) !== 0
        const wasDown = heldInputs.hasButton(btn)
        if (isDown === wasDown) continue
        if (relativeMouse.value) {
          flushRel()
          sendInput(relativeButtonMessage(btn, isDown))
        } else {
          cancelPendingMove()
          sendInput({ t: 'mouse_button', btn, down: isDown, x, y, mon: 0 })
        }
        heldInputs.button(btn, isDown)
      }
    }

    function onPointerMove(ev: PointerEvent) {
      if (fromOverlayUi(ev)) return
      // FR-111 — a finger's moves are the recognizer's to read.
      if (isGestureTouch(ev)) {
        touchStep('move', ev)
        return
      }
      // FR-109 — under Pointer Lock the position is frozen and only the
      // deltas mean anything; they go out as `mouse_rel` at the input gap.
      if (relativeMouse.value) {
        reconcileChordedButtons(ev, lastPointerNorm.x, lastPointerNorm.y)
        relAcc.add(ev.movementX, ev.movementY)
        scheduleRel()
        return
      }
      // SOTA (0.5.0) — GhostDesk-style proportional auto-pan in `original` /
      // `custom` modes when the scaled surface overflows the stage viewport.
      // Runs BEFORE `normalisedXY(ev)` so the coordinate sent to the host
      // matches the freshly scrolled visual position under the cursor.
      if (
        scrollAuto.value &&
        (scaleMode.value === 'original' || scaleMode.value === 'custom') &&
        ev.pointerType !== 'touch'
      ) {
        const sRect = surface.getBoundingClientRect()
        const target = computeAutoScrollTarget({
          localX: ev.clientX - sRect.left,
          localY: ev.clientY - sRect.top,
          clientWidth: surface.clientWidth,
          clientHeight: surface.clientHeight,
          scrollWidth: surface.scrollWidth,
          scrollHeight: surface.scrollHeight,
        })
        if (target) {
          if (surface.scrollLeft !== target.scrollLeft) surface.scrollLeft = target.scrollLeft
          if (surface.scrollTop !== target.scrollTop) surface.scrollTop = target.scrollTop
        }
      }
      const { x, y, insideVideo } = normalisedXY(ev)
      if (!insideVideo) return
      // FR-93 — every synthetic button-up reuses this (`releaseHeldInputs` on
      // blur or a hidden tab, and a drag that ends outside the picture), so it
      // must follow the POINTER. Updated on press and release only, it held
      // the press point: on the FR-93 lab a tab closed mid-drag let go at
      // (0.5,0.5) after the drag had reached (0.6,0.6), and the host's cursor
      // snapped back to where the drag began.
      lastPointerNorm = { x, y }
      reconcileChordedButtons(ev, x, y)
      pendingMove = { x, y, mon: 0 }
      schedulePendingMove()
    }

    // Cancel any RAF-queued mouse_move so it can't fire *after* a click
    // and overwrite whatever move the user does next. Without this, a
    // fast click-then-drag can register a stale mouse_move at the click
    // coords between the button event and the subsequent moves.
    function cancelPendingMove() {
      if (moveTimer !== null) {
        clearTimeout(moveTimer)
        moveTimer = null
      }
      pendingMove = null
    }

    // The stage also hosts real UI over the video: the "cannot capture" panel
    // with its RDP / retry buttons, and anything marked `data-rc-ui`. A press
    // there is the viewer's own, never the host's: capturing it to the stage
    // retargeted the click away from the button (field 11-18: "用 RDP 连接" and
    // "重试远控" did nothing) and forwarded a stray click to the host.
    function fromOverlayUi(ev: Event): boolean {
      return isOverlayUiTarget(ev.target)
    }

    function onPointerDown(ev: PointerEvent) {
      if (fromOverlayUi(ev)) return
      pointerInside = true
      ev.preventDefault()
      // FR-111 — a finger presses nothing yet: the recognizer decides what it
      // is (a tap, a drag, a long press, half of a two-finger gesture). One
      // landing outside the picture starts nothing, as a mouse press there
      // does, but a second finger during a gesture still counts.
      if (isGestureTouch(ev)) {
        // In trackpad mode the whole stage is the pad, letterbox included.
        const pad = touchMode.value === 'trackpad'
        if (!pad && !normalisedXY(ev).insideVideo && !touchActive()) return
        if (!touchActive()) {
          touchWheel.reset()
          padPointer = null
        }
        try { surface.setPointerCapture(ev.pointerId) } catch { /* noop */ }
        touchStep('down', ev)
        return
      }
      // FR-109 — relative mode presses where the host's pointer is. The
      // motion gathered so far goes first, so the press lands after it.
      if (relativeMouse.value) {
        flushRel()
        const btn = browserButton(ev.button)
        sendInput(relativeButtonMessage(btn, true))
        heldInputs.button(btn, true)
        pointerPresses.press(ev.pointerId, btn)
        return
      }
      const { x, y, insideVideo } = normalisedXY(ev)
      if (!insideVideo) return
      // FR-109 P3 — the host hid its cursor (an app captured the pointer):
      // this click enters relative mode. It is the gesture Pointer Lock needs,
      // not input: forwarded, an absolute press would first jump the captured
      // pointer to where the click happened.
      if (shouldAutoEnterRelative({
        allowed: relativeMouseAllowed.value,
        autoOff: relativeAutoOff,
        cursorHidden: hostCursorHidden.value || hostCursorClipped.value,
        cursorTracked: hostCursorTracked,
        hostLocked: hostLocked.value,
        suppressed: relativeAutoSuppressed,
        relativeActive: relativeMouse.value,
        inputGranted: inputGranted.value,
      })) {
        swallowedButton = browserButton(ev.button)
        relativeMouseAuto.value = true
        void enterRelativeMouse().then((ok) => {
          if (!ok) relativeMouseAuto.value = false
        })
        return
      }
      cancelPendingMove()
      surface.setPointerCapture(ev.pointerId)
      lastPointerNorm = { x, y }
      sendInput({ t: 'mouse_button', btn: browserButton(ev.button), down: true, x, y, mon: 0 })
      heldInputs.button(browserButton(ev.button), true)
      pointerPresses.press(ev.pointerId, browserButton(ev.button))
    }

    function onPointerUp(ev: PointerEvent) {
      // A press that started on the video holds pointer capture, so its up is
      // targeted at the stage; an overlay target means the press was the UI's.
      if (fromOverlayUi(ev)) return
      if (isGestureTouch(ev)) {
        try { surface.releasePointerCapture(ev.pointerId) } catch { /* noop */ }
        touchStep('up', ev)
        return
      }
      pointerPresses.end(ev.pointerId)
      // FR-109 P3 — the button-up of the click that entered relative mode.
      if (swallowedButton !== null && browserButton(ev.button) === swallowedButton) {
        swallowedButton = null
        return
      }
      if (relativeMouse.value) {
        flushRel()
        const btn = browserButton(ev.button)
        sendInput(relativeButtonMessage(btn, false))
        heldInputs.button(btn, false)
        return
      }
      try { surface.releasePointerCapture(ev.pointerId) } catch { /* noop */ }
      const { x, y, insideVideo } = normalisedXY(ev)
      cancelPendingMove()
      // A press we forwarded MUST get its release even when the pointer
      // ended outside the video (drag past the edge used to leave the
      // host's mouse button physically stuck down). Use the last inside
      // position for the up when the current one is out of bounds; a
      // stray up for a never-pressed button is harmless on the host.
      const btn = browserButton(ev.button)
      const ux = insideVideo ? x : lastPointerNorm.x
      const uy = insideVideo ? y : lastPointerNorm.y
      if (insideVideo) lastPointerNorm = { x, y }
      sendInput({ t: 'mouse_button', btn, down: false, x: ux, y: uy, mon: 0 })
      heldInputs.button(btn, false)
    }

    // FR-111 — a browser that takes a pointer over (a touch drag read as a pan
    // or a zoom, a system gesture) ends it with `pointercancel` and never sends
    // `pointerup`. The press is already on the host, so it must still be let
    // go, or the host's button stays down and the next touch's moves become a
    // drag (P0 measured exactly that). A cancel's position is not worth
    // trusting: release at the last point the pointer reached.
    function onPointerCancel(ev: PointerEvent) {
      if (isGestureTouch(ev)) {
        touchCancel(ev.pointerId)
        return
      }
      const btn = pointerPresses.end(ev.pointerId)
      if (btn === undefined) return
      if (relativeMouse.value) {
        flushRel()
      } else {
        try { surface.releasePointerCapture(ev.pointerId) } catch { /* noop */ }
        cancelPendingMove()
      }
      sendInput(releaseForCancelledPointer(btn, relativeMouse.value, lastPointerNorm))
      heldInputs.button(btn, false)
    }

    // #2367 — the agent turns a pixel wheel into 100 px steps and rounds every
    // frame on its own, so the few-pixel frames of a precision trackpad or a
    // high-resolution wheel scrolled nothing (10 × 20 px reached the host as
    // no wheel at all). Pixel-mode events are gathered and sent as whole steps,
    // like FR-111's touch scroll; a pause drops the carry, so a stopped scroll
    // leaves nothing behind for the next one.
    const pixelWheel = createWheelSteps()
    let pixelWheelIdle: ReturnType<typeof setTimeout> | null = null
    function onWheel(ev: WheelEvent) {
      if (fromOverlayUi(ev)) return
      ev.preventDefault()
      // SOTA (0.5.0) — flush any coalesced pointer move before dispatching a
      // wheel tick so scrolling always lands on the hovered window/pane.
      flushPendingMove()
      // Browser uses positive Y for down; agent does the same.
      if (ev.deltaMode !== 0) {
        sendInput({
          t: 'mouse_wheel',
          dx: ev.deltaX,
          dy: ev.deltaY,
          mode: ev.deltaMode === 1 ? 'line' : 'page',
        })
        return
      }
      const step = pixelWheel.add(ev.deltaX, ev.deltaY)
      if (step) sendInput({ t: 'mouse_wheel', dx: step.dx, dy: step.dy, mode: 'pixel' })
      if (pixelWheelIdle !== null) clearTimeout(pixelWheelIdle)
      pixelWheelIdle = setTimeout(() => {
        pixelWheelIdle = null
        pixelWheel.reset()
      }, WHEEL_CARRY_IDLE_MS)
    }

    // Track whether the pointer is currently over the remote-viewer
    // surface. When true, browser-eaten shortcuts like Ctrl+A / Ctrl+C
    // are intercepted locally (preventDefault) and forwarded to the
    // remote only. When false, the controller keeps normal browser UX
    // (Ctrl+T opens a new tab, Ctrl+F triggers find, etc.).
    let pointerInside = false
    function onPointerEnter() {
      pointerInside = true
      // rc.18: steal focus from whatever the operator clicked last
      // (typically a left-panel nav-drawer item) so Enter / Space /
      // Arrow keys pressed over the viewer DON'T fire the focused
      // element's `@click` keyboard-activation handler. Two-step:
      // blur the active element + focus our anchor. Anchor has
      // tabindex="-1" so it accepts programmatic focus without
      // entering Tab order.
      if (options?.focusAnchor) {
        const active = document.activeElement
        if (active instanceof HTMLElement && active !== options.focusAnchor) {
          active.blur()
        }
        try {
          options.focusAnchor.focus({ preventScroll: true })
        } catch {
          /* old browsers without `preventScroll`: blurring above is
             enough to fix the immediate bug; the focus call is
             defence-in-depth */
        }
      } else if (document.activeElement instanceof HTMLElement) {
        // No anchor given by caller — just blur. Active element ends
        // up on <body>; harmless.
        document.activeElement.blur()
      }
    }
    function onPointerLeave() { pointerInside = false }

    // Phase 5 (file-DC v2) — deferred Ctrl+V over viewer.
    //
    // When the operator hits Ctrl+V with the pointer over the viewer,
    // we don't immediately forward the keystroke. The browser fires
    // a `paste` event microseconds later; we use that to decide:
    //   - Files in clipboard  → upload them; the remote app does
    //     NOT receive a Ctrl+V keystroke (that wasn't the operator's
    //     intent — they meant "upload these files").
    //   - Text in clipboard   → mirror to the host clipboard via
    //     the existing `clipboard:write` + emit the deferred Ctrl+V
    //     so the remote app's paste sees the right text.
    //   - Empty clipboard     → emit the deferred Ctrl+V as a normal
    //     keystroke (operator intent unclear; preserve current
    //     behaviour).
    //
    // 50 ms timeout fallback: some browsers don't fire `paste` if
    // the clipboard is empty / denied. After 50 ms with the keystroke
    // still pending, flush it as a normal Ctrl+V. 50 ms is below the
    // human keystroke-perception threshold but well above paste-event
    // scheduling.
    //
    // The keyup is also intercepted while a deferral is active so we
    // don't emit a stray V-up against an un-down'd V on the agent.
    let pendingCtrlV: {
      mods: number
      modHids: number[]
      timer: ReturnType<typeof setTimeout> | null
    } | null = null
    const KEY_V_HID = 0x19

    // Every HID key / pointer button we press on the host is recorded here
    // and force-released when this window loses focus (alt-tab, minimize,
    // OS-level steal) — see createHeldInputTracker for the stuck-Alt story.
    const heldInputs = createHeldInputTracker()
    // Physical-key ownership map (`ev.code` -> transmitted HID code) so a
    // `keyup` ALWAYS releases the exact HID code that was transmitted on
    // `keydown` (even if modifiers changed mid-hold, focus moved to a text
    // field, or macOS Ctrl->Cmd translated `ControlLeft`/`ControlRight`).
    const physicalKeys = new Map<string, number>()
    // macOS AppKit suppresses `keyup` for non-modifier keys pressed while Cmd
    // (MetaLeft/MetaRight) is held. Track those `ev.code`s so releasing the
    // last physical Meta key synthesizes their missing KeyUp.
    const macMetaChordCodes = new Set<string>()
    const isMetaCode = (code: string) => code === 'MetaLeft' || code === 'MetaRight'
    const isMacClient = (): boolean => {
      const nav = globalThis.navigator as
        | (Navigator & { userAgentData?: { platform?: string } })
        | undefined
      if (!nav) return false
      const platform = nav.userAgentData?.platform || nav.platform || ''
      if (platform) return /mac/i.test(platform)
      const ua = nav.userAgent || ''
      return /macintosh|mac os x/i.test(ua) && !/iphone|ipad|ipod/i.test(ua)
    }
    const HELD_KEY_HEARTBEAT_MS = 500
    let heldKeyHeartbeatTimer: ReturnType<typeof setInterval> | null = null
    let sentNonEmptyHeldHeartbeat = false
    // FR-111 — which button each pointer pressed on the host, so a pointer the
    // browser cancels (a touch drag it took over as a pan) still lets go of
    // exactly that button, and one that pressed nothing releases nothing.
    const pointerPresses = createPointerPressTracker()
    // Last normalized pointer position inside the picture — synthetic
    // button-ups reuse it so releasing a stuck drag doesn't teleport the host
    // cursor. ⚠️ Every pointer MOVE updates it (onPointerMove), not only a
    // press: a press-only value is exactly the teleport this exists to avoid.
    let lastPointerNorm = { x: 0.5, y: 0.5 }

    // FR-111 P1 — a finger goes through the gesture recognizer (direct mode:
    // tap, drag, long press, two-finger tap / scroll, pinch); a mouse or a pen
    // keeps the paths above. `meshharbor-rc-touch=legacy` sends a finger down the
    // mouse's path, as before FR-111.
    const touchGestures = createDirectGestures()
    // A two-finger scroll's pixels, let out as whole agent wheel steps: the
    // agent rounds every frame on its own, so a few pixels each would scroll
    // nothing (the field showed exactly that).
    const touchWheel = createWheelSteps()
    const touchGesturesOn = stageTouchAction((() => {
      try {
        return globalThis.localStorage
      } catch {
        return null
      }
    })()) === 'none'
    let longPressTimer: ReturnType<typeof setTimeout> | null = null
    function isGestureTouch(ev: PointerEvent): boolean {
      return touchGesturesOn && ev.pointerType === 'touch' && !relativeMouse.value
    }
    function touchSample(ev: PointerEvent): TouchSample {
      const { x, y } = normalisedXY(ev)
      return {
        id: ev.pointerId,
        px: ev.clientX,
        py: ev.clientY,
        nx: Math.min(1, Math.max(0, x)),
        ny: Math.min(1, Math.max(0, y)),
        t: performance.now(),
      }
    }
    function runGestures(actions: GestureAction[]) {
      for (const a of actions) {
        switch (a.kind) {
          case 'press':
            cancelPendingMove()
            lastPointerNorm = { x: a.x, y: a.y }
            sendInput({ t: 'mouse_button', btn: a.btn, down: true, x: a.x, y: a.y, mon: 0 })
            heldInputs.button(a.btn, true)
            break
          case 'move':
            lastPointerNorm = { x: a.x, y: a.y }
            pendingMove = { x: a.x, y: a.y, mon: 0 }
            schedulePendingMove()
            break
          case 'release':
            cancelPendingMove()
            sendInput({ t: 'mouse_button', btn: a.btn, down: false, x: a.x, y: a.y, mon: 0 })
            heldInputs.button(a.btn, false)
            break
          case 'wheel': {
            // FR-111 decision 4 — a picture zoomed past the stage is panned by
            // the two fingers; the host scrolls only when it fits.
            if (options?.onTwoFingerScroll?.(a.dx, a.dy)) break
            const step = touchWheel.add(a.dx, a.dy)
            if (step) sendInput({ t: 'mouse_wheel', dx: step.dx, dy: step.dy, mode: 'pixel' })
            break
          }
          case 'zoom':
            options?.onPinchZoom?.(a.factor, a.cx, a.cy)
            break
        }
      }
      armTouchTimer()
    }

    // FR-111 P2 — trackpad mode. The finger moves the host's pointer; its
    // travel is measured in the picture's own normalised space, so letterbox
    // and zoom are already accounted for.
    const trackpad = createTrackpadGestures()
    /** For an agent without `mouse-rel`: where the host's pointer is, seeded
     *  from the last `cursor:pos` when a gesture starts, then moved by the
     *  finger. */
    let padPointer: { x: number; y: number } | null = null
    function hostPointerNorm(): { x: number; y: number } {
      const pos = cursor.value.pos
      const w = mediaIntrinsicW.value
      const h = mediaIntrinsicH.value
      if (pos && w > 0 && h > 0) return { x: clamp01(pos.x / w), y: clamp01(pos.y / h) }
      return { ...lastPointerNorm }
    }
    /** A finger's travel in CSS pixels, as a share of the picture. */
    function padTravel(dx: number, dy: number): { x: number; y: number } {
      const r = surface.getBoundingClientRect()
      const cx = r.left + r.width / 2
      const cy = r.top + r.height / 2
      const a = normalisedXY({ clientX: cx, clientY: cy } as MouseEvent)
      const b = normalisedXY({ clientX: cx + dx, clientY: cy + dy } as MouseEvent)
      return { x: b.x - a.x, y: b.y - a.y }
    }
    function runTrackpad(actions: TrackpadAction[]) {
      // An agent that takes `mouse_rel` (FR-109) gets the travel as motion and
      // presses where its pointer is; an older one gets absolute moves from
      // the pointer's last known position.
      const rel = relativeMouseAllowed.value
      for (const a of actions) {
        switch (a.kind) {
          case 'pointer': {
            const t = padTravel(a.dx, a.dy)
            if (rel) {
              relAcc.add(t.x * mediaIntrinsicW.value, t.y * mediaIntrinsicH.value)
              scheduleRel()
            } else {
              const p = padPointer ?? hostPointerNorm()
              padPointer = { x: clamp01(p.x + t.x), y: clamp01(p.y + t.y) }
              lastPointerNorm = { ...padPointer }
              pendingMove = { x: padPointer.x, y: padPointer.y, mon: 0 }
              schedulePendingMove()
            }
            break
          }
          case 'press':
          case 'release': {
            const down = a.kind === 'press'
            if (rel) {
              flushRel()
              sendInput(relativeButtonMessage(a.btn, down))
            } else {
              const p = padPointer ?? hostPointerNorm()
              cancelPendingMove()
              sendInput({ t: 'mouse_button', btn: a.btn, down, x: p.x, y: p.y, mon: 0 })
            }
            heldInputs.button(a.btn, down)
            break
          }
          case 'wheel': {
            const step = touchWheel.add(a.dx, a.dy)
            if (step) sendInput({ t: 'mouse_wheel', dx: step.dx, dy: step.dy, mode: 'pixel' })
            break
          }
          case 'zoom':
            options?.onPinchZoom?.(a.factor, a.cx, a.cy)
            break
        }
      }
      armTouchTimer()
    }

    /** Re-arm the long-press / hold timer for whatever the current mode's
     *  recognizer waits on now. */
    function armTouchTimer() {
      if (longPressTimer !== null) {
        clearTimeout(longPressTimer)
        longPressTimer = null
      }
      const pad = touchMode.value === 'trackpad'
      const due = pad ? trackpad.deadline() : touchGestures.deadline()
      if (due !== null) {
        longPressTimer = setTimeout(() => {
          longPressTimer = null
          if (pad) runTrackpad(trackpad.tick(performance.now()))
          else runGestures(touchGestures.tick(performance.now()))
        }, Math.max(0, due - performance.now()) + 5)
      }
    }

    // FR-111 P3 — the on-screen controls' presses. A key goes out as the
    // keyboard's frame would (Ctrl as Cmd on a Mac host, FR-13); a mouse
    // button and the stick take the trackpad's two paths. What they hold is
    // tracked like any other press, so a blur or a detach lets go of it, and
    // a release for something already let go is dropped.
    const controlKeys = new Map<number, number>() // the usage pressed → the usage sent
    const controlBtns = new Set<MouseBtn>()
    const stageControls: ControlsSink = {
      key(code, down) {
        if (down === controlKeys.has(code)) return
        let sent = code
        if (down) {
          if (hostIsMac.value && ctrlAsCmd.value && (code === 0xe0 || code === 0xe4)) sent = 0xe3
          const mods = modsOf([...controlKeys.values(), sent])
          const usedCh = acquireHidOwner(sent, `ctrl:${code}`, mods, isModifierHid(sent))
          if (usedCh) {
            controlKeys.set(code, sent)
            heldInputs.key(sent, true)
            syncHeldKeyHeartbeat()
          }
        } else {
          sent = controlKeys.get(code) ?? code
          controlKeys.delete(code)
          const emitted = releaseHidOwner(sent, `ctrl:${code}`, modsOf(controlKeys.values()), true)
          if (emitted) heldInputs.key(sent, false)
          syncHeldKeyHeartbeat()
        }
      },
      button(btn, down) {
        if (down === controlBtns.has(btn)) return
        if (down) controlBtns.add(btn)
        else controlBtns.delete(btn)
        if (relativeMouseAllowed.value) {
          flushRel()
          sendInput(relativeButtonMessage(btn, down))
        } else {
          const p = padPointer ?? hostPointerNorm()
          cancelPendingMove()
          sendInput({ t: 'mouse_button', btn, down, x: p.x, y: p.y, mon: 0 })
        }
        heldInputs.button(btn, down)
      },
      move(dx, dy) {
        if (relativeMouseAllowed.value) {
          relAcc.add(dx, dy)
          scheduleRel()
          return
        }
        const w = mediaIntrinsicW.value
        const h = mediaIntrinsicH.value
        if (w <= 0 || h <= 0) return
        const p = padPointer ?? hostPointerNorm()
        padPointer = { x: clamp01(p.x + dx / w), y: clamp01(p.y + dy / h) }
        lastPointerNorm = { ...padPointer }
        pendingMove = { x: padPointer.x, y: padPointer.y, mon: 0 }
        schedulePendingMove()
      },
      begin() {
        padPointer = null
      },
      end() {
        padPointer = null
      },
      width: () => mediaIntrinsicW.value,
    }
    controlsSink = stageControls

    /** One touch event, to the current mode's recognizer. */
    function touchStep(kind: 'down' | 'move' | 'up', ev: PointerEvent) {
      const p = touchSample(ev)
      if (touchMode.value === 'trackpad') runTrackpad(trackpad[kind](p))
      else runGestures(touchGestures[kind](p))
    }
    function touchCancel(id: number) {
      if (touchMode.value === 'trackpad') runTrackpad(trackpad.cancel(id))
      else runGestures(touchGestures.cancel(id))
    }
    function touchActive(): boolean {
      return touchMode.value === 'trackpad' ? trackpad.active() : touchGestures.active()
    }

    function collectHeldKeySnapshot(): number[] {
      if (physicalKeys.size === 0 && controlKeys.size === 0) return []
      const set = new Set<number>()
      for (const hid of physicalKeys.values()) set.add(hid)
      for (const hid of controlKeys.values()) set.add(hid)
      return Array.from(set)
    }

    function sendHeldKeysHeartbeat(heldKeys: number[]): boolean {
      if (
        !inputGranted.value ||
        adminTakenOver.value ||
        (silentMonitor && !adminTakeoverActive.value)
      ) {
        return false
      }
      const ch =
        channels.inputReliable && channels.inputReliable.readyState === 'open'
          ? channels.inputReliable
          : channels.inputReliable && channels.inputReliable.readyState === 'connecting'
            ? null
            : channels.input
      if (!ch || ch.readyState !== 'open') return false
      inputHeartbeatSeq = ((inputHeartbeatSeq + 1) >>> 0) || 1
      try {
        ch.send(
          JSON.stringify({
            t: 'heartbeat',
            seq: inputHeartbeatSeq,
            ts_ms: Date.now(),
            held_keys: heldKeys,
          }),
        )
        return true
      } catch {
        return false
      }
    }

    function clearHeldKeyHeartbeatTimer() {
      if (heldKeyHeartbeatTimer !== null) {
        clearInterval(heldKeyHeartbeatTimer)
        heldKeyHeartbeatTimer = null
      }
    }

    function syncHeldKeyHeartbeat() {
      const heldKeys = collectHeldKeySnapshot()
      if (heldKeys.length > 0) {
        if (heldKeyHeartbeatTimer === null) {
          heldKeyHeartbeatTimer = setInterval(() => {
            const current = collectHeldKeySnapshot()
            if (current.length === 0) {
              clearHeldKeyHeartbeatTimer()
              return
            }
            if (sendHeldKeysHeartbeat(current)) {
              sentNonEmptyHeldHeartbeat = true
            }
          }, HELD_KEY_HEARTBEAT_MS)
        }
      } else {
        clearHeldKeyHeartbeatTimer()
        if (sentNonEmptyHeldHeartbeat) {
          sentNonEmptyHeldHeartbeat = false
          sendHeldKeysHeartbeat([])
        }
      }
    }

    function releaseHeldInputs() {
      // A pending Ctrl+V deferral must not fire its 50 ms fallback AFTER
      // focus already left this window (it would paste at the host while
      // the operator is working in a local app).
      if (pendingCtrlV?.timer) clearTimeout(pendingCtrlV.timer)
      pendingCtrlV = null
      macMetaChordCodes.clear()
      physicalKeys.clear()
      ctrlSubState.held?.clear()
      ctrlSubState.ctrlHeldAsCmd = false
      const held = heldInputs.releaseAll()
      // FR-111 P3 — this lets go of the on-screen controls' presses too, so
      // the overlay's own release later is a duplicate and is dropped.
      controlKeys.clear()
      controlBtns.clear()
      const keysToRelease = new Set<number>(held.keys)
      for (const code of hidOwners.keys()) keysToRelease.add(code)
      hidOwners.clear()
      for (const btn of held.buttons) {
        // FR-109 — in relative mode there is no position to go back to: the
        // host app owns the cursor, so let go where it is.
        sendInput(relativeMouse.value
          ? relativeButtonMessage(btn, false)
          : {
              t: 'mouse_button',
              btn,
              down: false,
              x: lastPointerNorm.x,
              y: lastPointerNorm.y,
              mon: 0,
            })
      }
      for (const code of keysToRelease) {
        sendInput({ t: 'key', code, down: false, mods: 0 })
      }
      syncHeldKeyHeartbeat()
      inputReleaseEpoch.value += 1
    }

    activeReleaseHeldInputs = releaseHeldInputs
    stopHeldKeyHeartbeat = clearHeldKeyHeartbeatTimer

    function isModFamilyHeld(hid: number): boolean {
      const pair: readonly [number, number] =
        hid === 0xe0 || hid === 0xe4
          ? [0xe0, 0xe4]
          : hid === 0xe1 || hid === 0xe5
            ? [0xe1, 0xe5]
            : hid === 0xe2 || hid === 0xe6
              ? [0xe2, 0xe6]
              : [0xe3, 0xe7]
      return (
        hidIsOwned(pair[0]) ||
        hidIsOwned(pair[1]) ||
        heldInputs.hasKey(pair[0]) ||
        heldInputs.hasKey(pair[1])
      )
    }

    function snapshotPasteModHids(mods: number): number[] {
      const hids: number[] = []
      const pushUnique = (hid: number) => {
        if (!hids.includes(hid)) hids.push(hid)
      }
      for (const hid of physicalKeys.values()) {
        if (isModifierHid(hid)) pushUnique(hid)
      }
      for (const hid of controlKeys.values()) {
        if (isModifierHid(hid)) pushUnique(hid)
      }
      // Bitmask: 0x01 = Ctrl, 0x02 = Shift, 0x04 = Alt, 0x08 = Meta.
      const wantMeta =
        (mods & 0x08) !== 0 || (hostIsMac.value && ctrlAsCmd.value && (mods & 0x01) !== 0)
      const wantCtrl = !wantMeta && (mods & 0x01) !== 0
      if (wantMeta && !hids.includes(0xe3) && !hids.includes(0xe7)) pushUnique(0xe3)
      if (wantCtrl && !hids.includes(0xe0) && !hids.includes(0xe4)) pushUnique(0xe0)
      if ((mods & 0x02) !== 0 && !hids.includes(0xe1) && !hids.includes(0xe5)) pushUnique(0xe1)
      if ((mods & 0x04) !== 0 && !hids.includes(0xe2) && !hids.includes(0xe6)) pushUnique(0xe2)
      return hids
    }

    function flushPendingCtrlV() {
      if (!pendingCtrlV) return
      const { mods, modHids } = pendingCtrlV
      if (pendingCtrlV.timer) clearTimeout(pendingCtrlV.timer)
      pendingCtrlV = null
      // Enigo and uinput ignore the `mods` bitmask on key events and rely on
      // physical modifier state on the host. If the operator already released
      // any modifier from the paste chord (e.g. Ctrl or Shift in Ctrl+Shift+V)
      // while waiting for the clipboard ACK, bracket V with every missing
      // modifier from the keydown snapshot and release them afterward.
      const missing = modHids.filter((hid) => !isModFamilyHeld(hid))
      for (const modHid of missing) {
        sendInput({ t: 'key', code: modHid, down: true, mods })
      }
      sendInput({ t: 'key', code: KEY_V_HID, down: true, mods })
      sendInput({ t: 'key', code: KEY_V_HID, down: false, mods })
      for (let i = missing.length - 1; i >= 0; i--) {
        sendInput({ t: 'key', code: missing[i]!, down: false, mods: 0 })
      }
    }

    function isCtrlVOverViewer(ev: KeyboardEvent): boolean {
      // Locked fullscreen counts as "over the viewer": pointerInside
      // is driven by pointerenter/leave on the surface and can be
      // stale right after entering fullscreen via the toolbar button
      // (which sits OUTSIDE the fullscreen target). Without this, the
      // locked-mode preventDefault-everything policy would suppress
      // the paste event and degrade Ctrl+V to a stale-clipboard flush.
      if (!pointerInside && !keyboardLockActive.value) return false
      if (ev.isComposing || ev.keyCode === 229) return false
      if (ev.code !== 'KeyV') return false
      // Exclude AltGr (Windows synthesizes Ctrl+Alt for AltGr; browsers also
      // set AltGraph) and any Alt chord — AltGr+V types a layout character,
      // not clipboard paste.
      if (ev.getModifierState?.('AltGraph') || ev.altKey) return false
      if (!(ev.ctrlKey || ev.metaKey)) return false
      // If focus is in an INPUT / TEXTAREA / contenteditable element,
      // the operator is editing a page text field — let the native
      // paste flow happen there; don't intercept.
      const target = ev.target as Element | null
      if (target) {
        const tag = target.tagName
        if (tag === 'INPUT' || tag === 'TEXTAREA') return false
        const editable = (target as HTMLElement).isContentEditable
        if (editable) return false
      }
      return true
    }

    /** Ctrl+C over viewer (rc.18 P5). Mirrors the Ctrl+V helper's
     *  carve-out for page-text-field focus so the operator's normal
     *  copy-from-form-field doesn't get hijacked. */
    function isCtrlCOverViewer(ev: KeyboardEvent): boolean {
      // Same locked-fullscreen carve-out as isCtrlVOverViewer.
      if (!pointerInside && !keyboardLockActive.value) return false
      if (ev.isComposing || ev.keyCode === 229) return false
      if (ev.code !== 'KeyC') return false
      if (ev.getModifierState?.('AltGraph') || ev.altKey) return false
      if (!(ev.ctrlKey || ev.metaKey)) return false
      const target = ev.target as Element | null
      if (target) {
        const tag = target.tagName
        if (tag === 'INPUT' || tag === 'TEXTAREA') return false
        const editable = (target as HTMLElement).isContentEditable
        if (editable) return false
      }
      return true
    }

    /** Schedule a 25 ms-delayed read of the host's clipboard + mirror
     *  to the browser's `navigator.clipboard`. 25 ms is enough for
     *  the remote app to finish its copy (well under human perception)
     *  and avoids a race with the agent's Ctrl+C HID handling.
     *
     *  On failure (DC closed, agent doesn't reply within 5 s, or
     *  `writeText` is refused by the browser's user-gesture policy)
     *  the caller's `onClipboardMirrored(text, false)` fires so the
     *  parent component can surface a snackbar with a manual Copy
     *  button — keeps the operator's intent reachable.
     */
    function scheduleClipboardMirror() {
      // v2 — when change events are flowing, the agent pushes the
      // fresh copy the instant its clipboard changes; the delayed
      // read-back mirror is redundant (and its writeText would fight
      // the event's own apply).
      if (
        clipboardAutoSyncEnabled.value &&
        supportsClipboardEvents.value &&
        !clipboardSyncBlocked.value
      ) {
        return
      }
      const delayMs = 25
      setTimeout(() => {
        // Fire-and-forget. We deliberately don't await in the
        // keydown handler — the host needs to process Ctrl+C before
        // its clipboard reflects the copy.
        getAgentClipboard()
          .then(async (text: string) => {
            if (!text) return // remote clipboard was empty; no-op
            let ok = false
            try {
              await navigator.clipboard.writeText(text)
              ok = true
            } catch {
              // Browser denied (no user-gesture chain, no permission,
              // or no clipboard-write API in this context). The
              // callback exposes the text for a fallback path.
              ok = false
            }
            options?.onClipboardMirrored?.(text, ok)
          })
          .catch(() => {
            // Agent didn't respond, DC closed, etc. — silent drop;
            // the operator's local clipboard stays unchanged, same
            // as pre-rc.18 behaviour.
          })
      }, delayMs)
    }

    function onKey(ev: KeyboardEvent, down: boolean) {
      const modsOfEvent = () =>
        (ev.ctrlKey ? 1 : 0) |
        (ev.shiftKey ? 2 : 0) |
        (ev.altKey ? 4 : 0) |
        (ev.metaKey ? 8 : 0)

      // Physical-key release guarantee: if we transmitted a HID KeyDown for
      // `ev.code`, ALWAYS transmit KeyUp(hid) BEFORE `isLocalTextField`,
      // `isCtrlVOverViewer`, `isComposing`, or `decideKeyAction` can drop it.
      // Eliminates the `Ctrl+A -> aaaaa...` stuck-key bug when Ctrl releases
      // before A.
      if (!down && physicalKeys.has(ev.code)) {
        const hid = physicalKeys.get(ev.code)!
        physicalKeys.delete(ev.code)
        macMetaChordCodes.delete(ev.code)
        const rawHid = kbdCodeToHid(ev.code)
        if (rawHid === 0xe0 || rawHid === 0xe4) {
          ctrlSubState.held?.delete(rawHid)
          ctrlSubState.ctrlHeldAsCmd = ctrlSubState.held
            ? Array.from(ctrlSubState.held.values()).includes(0xe3)
            : false
        }
        const inLocalField = isLocalTextField(ev.target)
        const inMobileCapture = isMobileKeyboardCapture(ev.target)
        if (!inLocalField) {
          if (inMobileCapture || shouldPreventDefault(ev, pointerInside, keyboardLockActive.value)) {
            ev.preventDefault()
          }
          if (inMobileCapture || pointerInside || keyboardLockActive.value) {
            ev.stopPropagation()
          }
        }
        const releaseMods = modsOfEvent()
        const emitted = releaseHidOwner(hid, `phys:${ev.code}`, releaseMods, false)
        if (emitted) heldInputs.key(hid, false)
        // On macOS browsers, AppKit swallows `keyup` for non-modifier keys
        // pressed while Cmd (`MetaLeft`/`MetaRight`) is held. Once the last
        // physical Meta key releases, synthesize `KeyUp` for every surviving
        // chord key so neither `physicalKeys` nor the 500 ms heartbeat pins it.
        if (
          isMetaCode(ev.code) &&
          !physicalKeys.has('MetaLeft') &&
          !physicalKeys.has('MetaRight') &&
          macMetaChordCodes.size > 0
        ) {
          for (const chordCode of Array.from(macMetaChordCodes)) {
            macMetaChordCodes.delete(chordCode)
            const chordHid = physicalKeys.get(chordCode)
            if (chordHid === undefined) continue
            physicalKeys.delete(chordCode)
            const chordEmitted = releaseHidOwner(chordHid, `phys:${chordCode}`, releaseMods, false)
            if (chordEmitted) heldInputs.key(chordHid, false)
          }
        }
        syncHeldKeyHeartbeat()
        return
      }

      // FR-111 P4b-2 — a dialog is taking the typing: leave the event to it,
      // untouched (no preventDefault, no stopPropagation).
      if (keyboardPaused.value) return
      // MeshHarbor — the same for any text field of this page (the file
      // browser's path box): its keys are for the field, never the host. A
      // release still goes out when the host holds that key (pressed while
      // the viewer had focus), so moving focus mid-press strands nothing.
      if (isLocalTextField(ev.target)) {
        const code = down ? null : kbdCodeToHid(ev.code)
        if (code === null || !heldInputs.hasKey(code)) return
      }

      // Coordinate hardware Bluetooth keyboards vs OS soft keyboards on
      // MobileKeyboard's hidden `.mobile-keyboard-capture` textarea:
      // - Soft keyboard / IME (`!ev.code`, `isComposing`, `keyCode === 229`)
      //   or active sticky toolbar modifiers belong to `MobileKeyboard.vue`.
      // - Physical Bluetooth keyboards (`ev.code` non-empty, no sticky mods)
      //   are handled ONCE here with `preventDefault()` + `stopPropagation()`
      //   so `MobileKeyboard.vue`'s `@keydown`/`@input` never double-fire.
      const inMobileCapture = isMobileKeyboardCapture(ev.target)
      if (inMobileCapture) {
        const el = ev.target as HTMLElement
        if (!ev.code || ev.isComposing || ev.keyCode === 229 || el.dataset?.stickyMods === '1') {
          return
        }
      }

      // Guard browser-chrome shortcut focus steal when `!pointerInside` (and
      // not in Keyboard Lock): release any held modifier (e.g. Ctrl pressed
      // right before Ctrl+L / Ctrl+T / Ctrl+F) and let the browser handle the
      // shortcut without injecting stuck shortcut keys into the host.
      if (
        down &&
        !pointerInside &&
        !keyboardLockActive.value &&
        isBrowserChromeShortcut(ev, (k) => ev.getModifierState(k))
      ) {
        releaseHeldInputs()
        return
      }

      // Ctrl+Alt+End (RDP convention) / literal Ctrl+Alt+Del →
      // canonical SAS sequence via sendCtrlAltDel(). Swallow BOTH key
      // directions so no stray End/Delete HID events reach the host;
      // `ev.repeat` guard fires the SAS exactly once per held chord.
      // Gated on driving intent: pointer over the viewer OR locked
      // fullscreen (where pointerInside can be stale until the first
      // boundary event). Must run BEFORE the Ctrl+V deferral — the
      // chords are disjoint but the ordering keeps this hot path
      // first-match.
      if (
        isRemoteSasChord(ev, (k) => ev.getModifierState(k)) &&
        (pointerInside || keyboardLockActive.value)
      ) {
        ev.preventDefault()
        ev.stopPropagation()
        if (down && !ev.repeat) sendCtrlAltDel()
        return
      }

      // Ctrl+V deferral path. Keep preventDefault on keydown so the
      // subsequent `paste` event fires (and so the browser doesn't
      // run a default for the V key). Skip the normal sendInput path
      // — flushPendingCtrlV / paste handler will emit the keystroke
      // if the clipboard didn't have files.
      if (isCtrlVOverViewer(ev)) {
        // CRITICAL: do NOT call ev.preventDefault() on this keydown.
        // Per HTML spec, preventDefault on a keydown that would
        // trigger paste suppresses the subsequent `paste` event
        // entirely — `clipboardData` is never delivered to our
        // listener and the deferred-keystroke design degenerates
        // into "always flush as plain Ctrl+V" (rc.12-rc.15 bug).
        // Field repro rc.15 2026-05-07: Ctrl+V never uploads files.
        //
        // Instead: stash pendingCtrlV (skip the sendInput keystroke
        // forwarding) and let the browser's natural paste pipeline
        // fire. The window-level `paste` listener decides — files →
        // upload, text → clipboard:write + flush keystroke, empty
        // clipboard → 50 ms timer flushes as normal Ctrl+V.
        //
        // Keystroke forwarding is suppressed by the `return` below
        // (we exit before `sendInput`); the host won't see Ctrl+V
        // until the paste handler explicitly flushes it.
        if (down) {
          if (pendingCtrlV?.timer) clearTimeout(pendingCtrlV.timer)
          const mods = modsOfEvent()
          const modHids = snapshotPasteModHids(mods)
          const timer = setTimeout(() => {
            // Paste didn't fire (empty clipboard / browser denied
            // the read) — flush as a normal Ctrl+V keystroke so
            // the operator's chord still reaches the remote app.
            flushPendingCtrlV()
          }, 50)
          pendingCtrlV = { mods, modHids, timer }
        }
        // rc.18: stop propagation so a focused nav-drawer item
        // doesn't ALSO see the Ctrl+V and trigger its own
        // keyboard-activation. Capture-phase keydown means we run
        // before the focused element's bubble-phase handlers.
        if (pointerInside || keyboardLockActive.value) ev.stopPropagation()
        // keyup with a pending deferral: don't emit a stray V-up.
        // The flush path emits both down + up together.
        return
      }

      // Drop auto-repeat on modifier keys (`0xe0..=0xe7`).
      const rawHidForRepeat = kbdCodeToHid(ev.code)
      if (down && ev.repeat && rawHidForRepeat !== null && isModifierHid(rawHidForRepeat)) {
        if (inMobileCapture || shouldPreventDefault(ev, pointerInside, keyboardLockActive.value)) {
          ev.preventDefault()
        }
        if (inMobileCapture || pointerInside || keyboardLockActive.value) ev.stopPropagation()
        return
      }

      // While `ev.code` is held in `physicalKeys`, a repeated `keydown` MUST
      // NEVER transition into `key_text` (e.g., if Ctrl is released while A
      // stays held): keep emitting on the HID `key` lane.
      if (down && ev.repeat && physicalKeys.has(ev.code)) {
        if (ev.isComposing || ev.keyCode === 229) return
        const heldHid = physicalKeys.get(ev.code)!
        if (inMobileCapture || shouldPreventDefault(ev, pointerInside, keyboardLockActive.value)) {
          ev.preventDefault()
        }
        if (inMobileCapture || pointerInside || keyboardLockActive.value) ev.stopPropagation()
        if (!isModifierHid(heldHid)) {
          sendInput({ t: 'key', code: heldHid, down: true, mods: modsOfEvent() })
        }
        return
      }

      const action = decideKeyAction(ev, down, (k) => ev.getModifierState(k))
      if (action.kind === 'drop') return
      if (inMobileCapture || shouldPreventDefault(ev, pointerInside, keyboardLockActive.value)) {
        ev.preventDefault()
      }
      // rc.18: stop propagation when pointer is over viewer so a
      // focused page button / nav-drawer item doesn't ALSO see this
      // keystroke and fire its own keyboard-activation `@click`. The
      // capture-phase registration of this listener (see below) means
      // stopPropagation here cuts the bubble path before any focused
      // descendant runs its handler. Locked fullscreen counts too.
      if (inMobileCapture || pointerInside || keyboardLockActive.value) ev.stopPropagation()
      if (action.kind === 'text') {
        sendInput({ t: 'key_text', text: action.text })
      } else {
        if (action.down && ev.repeat && isModifierHid(action.code)) return
        // FR-13 (#789): on a mac host, rewrite Ctrl→Cmd (0xe0/0xe4→0xe3)
        // unless the operator disabled translation. The held tracker
        // records the SUBSTITUTED code so focus-loss release matches what
        // the host believes is down.
        const code = translateModifierForHost(
          action.code,
          action.down,
          hostIsMac.value && ctrlAsCmd.value,
          ctrlSubState,
        )
        // MeshHarbor — never a release the host never saw pressed: a key whose
        // press went to a field of this page (Tab moving focus OUT of the file
        // browser's path box releases on the next control) reached the host as
        // a lone key-up (field, 2026-11-20).
        if (!action.down && !heldInputs.hasKey(code)) return
        if (action.down) {
          const usedCh = acquireHidOwner(code, `phys:${ev.code}`, action.mods, isModifierHid(code))
          if (usedCh) {
            physicalKeys.set(ev.code, code)
            if (
              isMacClient() &&
              !isModifierHid(code) &&
              (physicalKeys.has('MetaLeft') || physicalKeys.has('MetaRight') || ev.metaKey)
            ) {
              macMetaChordCodes.add(ev.code)
            }
            heldInputs.key(code, true)
            syncHeldKeyHeartbeat()
          }
        } else {
          const emitted = releaseHidOwner(code, `phys:${ev.code}`, action.mods, true)
          if (emitted) {
            heldInputs.key(code, false)
            syncHeldKeyHeartbeat()
          }
        }
      }
      // rc.18: after a Ctrl+C-over-viewer is forwarded to the host,
      // schedule the auto-mirror of the host's clipboard back to the
      // browser. Only fire on `down` (Ctrl+C produces a down event;
      // we don't want to fire twice on up). Carve-outs (focus inside
      // INPUT/TEXTAREA/contenteditable) live in isCtrlCOverViewer.
      if (down && isCtrlCOverViewer(ev)) {
        scheduleClipboardMirror()
      }
    }

    function onPaste(ev: ClipboardEvent) {
      // Only respond if we deferred a Ctrl+V keystroke. Native paste
      // events that come from elsewhere (e.g. an editable field
      // outside the deferral path) keep their default handling.
      if (!pendingCtrlV) return
      const dt = ev.clipboardData
      if (!dt) {
        flushPendingCtrlV()
        return
      }

      // Files take precedence — operator intent is "upload these".
      if (dt.files && dt.files.length > 0 && options?.onFilesPasted) {
        ev.preventDefault()
        if (pendingCtrlV.timer) clearTimeout(pendingCtrlV.timer)
        pendingCtrlV = null
        const files: File[] = []
        for (let i = 0; i < dt.files.length; i++) files.push(dt.files[i])
        options.onFilesPasted(files)
        return
      }

      // Text path: mirror to host clipboard so the remote app's
      // paste sees the right content, then emit the Ctrl+V keystroke.
      const text = dt.getData('text') ?? ''
      // v2.1 — rich paste: the paste event exposes text/html
      // SYNCHRONOUSLY (no clipboard.read() needed). When the agent
      // takes html, ship both formats so the remote app pastes
      // formatting (tables, bold, web images), ack-gated like text.
      const html = dt.getData('text/html') ?? ''
      // v2.2 — full fidelity via the local bridge: read the machine's
      // RTF (embedded images the paste event can't carry) and ship it,
      // ack-gated. Only when both ends support native AND a local
      // bridge is present; else fall through to html/text.
      if (html && canUseNativeClipboard.value) {
        const ch = channels.clipboard
        if (ch && ch.readyState === 'open') {
          if (pendingCtrlV?.timer) {
            clearTimeout(pendingCtrlV.timer)
            pendingCtrlV.timer = null
          }
          void (async () => {
            let sent = false
            const native = await readLocalNativeClipboard()
            if (native) {
              const rtfHash = hashClipboardBytes(native.rtf)
              if (clipboardEchoGate.knows(rtfHash)) {
                // Auto-sync already delivered this content — but the gate
                // records at SEND time, so its write-ack may still be
                // outstanding; flushing before the OS write lands pastes
                // the STALE clipboard (the race the ack gate exists for).
                await awaitOutstandingClipboardWrite(rtfHash)
                flushPendingCtrlV()
                return
              }
              const built = buildClipboardNativeFrames(native.rtf, native.html, native.text)
              if (built && (await sendRichFramesOverDc(ch, built))) {
                clipboardEchoGate.recordPushed(rtfHash)
                if (text) clipboardEchoGate.recordPushed(hashClipboardText(text))
                if (supportsClipboardAck.value) {
                  await awaitClipboardAck(built.id, CLIPBOARD_ACK_TIMEOUT_MS)
                }
                sent = true
              }
            }
            // Bridge had no RTF / oversized / failed → html fallback
            // (still ack-gated) so the paste isn't downgraded to text.
            if (!sent && supportsClipboardHtml.value) {
              const built = buildClipboardHtmlFrames(html, text)
              if (built && (await sendRichFramesOverDc(ch, built))) {
                clipboardEchoGate.recordPushed(hashClipboardHtml(html, text))
                if (text) clipboardEchoGate.recordPushed(hashClipboardText(text))
                if (supportsClipboardAck.value) {
                  await awaitClipboardAck(built.id, CLIPBOARD_ACK_TIMEOUT_MS)
                }
              }
            }
            flushPendingCtrlV()
          })()
          return
        }
      }
      if (html && supportsClipboardHtml.value) {
        const ch = channels.clipboard
        if (ch && ch.readyState === 'open') {
          const combinedHash = hashClipboardHtml(html, text)
          if (clipboardEchoGate.knows(combinedHash)) {
            // Known content, but its write-ack may still be outstanding
            // (gate records at SEND time) — hold the flush until it lands.
            // Park the 50 ms fallback: the awaited path owns the flush now.
            if (pendingCtrlV?.timer) {
              clearTimeout(pendingCtrlV.timer)
              pendingCtrlV.timer = null
            }
            void awaitOutstandingClipboardWrite(combinedHash).then(() => flushPendingCtrlV())
            return
          }
          const built = buildClipboardHtmlFrames(html, text)
          if (built) {
            if (pendingCtrlV?.timer) {
              clearTimeout(pendingCtrlV.timer)
              pendingCtrlV.timer = null
            }
            void (async () => {
              const ok = await sendRichFramesOverDc(ch, built)
              if (ok) {
                clipboardEchoGate.recordPushed(combinedHash)
                if (text) clipboardEchoGate.recordPushed(hashClipboardText(text))
                if (supportsClipboardAck.value) {
                  await awaitClipboardAck(built.id, CLIPBOARD_ACK_TIMEOUT_MS)
                }
              }
              flushPendingCtrlV()
            })()
            return
          }
          // Oversized html → fall through to the plain-text path.
        }
      }
      if (text) {
        const ch = channels.clipboard
        if (ch && ch.readyState === 'open') {
          const hash = hashClipboardText(text)
          if (clipboardEchoGate.knows(hash)) {
            // The gate records at SEND time, so the auto-sync write-ack may
            // still be outstanding; flushing early pastes the STALE
            // clipboard. Park the 50 ms fallback — the awaited path owns
            // the flush now.
            if (pendingCtrlV?.timer) {
              clearTimeout(pendingCtrlV.timer)
              pendingCtrlV.timer = null
            }
            void awaitOutstandingClipboardWrite(hash).then(() => flushPendingCtrlV())
            return
          }
          try {
            // rc.44 — `sendClipboardWriteOverDc` picks the legacy
            // single-envelope shape for ≤12 KB texts (back-compat
            // with older agents) or splits into `clipboard:write-chunk`
            // envelopes for larger texts to stay under the SCTP
            // `max_message_size` ceiling.
            const { id } = sendClipboardWriteOverDc(ch, text)
            clipboardEchoGate.recordPushed(hash)
            trackClipboardWrite(hash, id)
            if (supportsClipboardAck.value) {
              // v2 — flush the deferred keystroke only after the agent
              // confirms the OS clipboard write. Without this gate the
              // keystroke (unordered input DC) routinely beat the
              // write (ordered clipboard DC + worker-thread hop) and
              // the remote app pasted the STALE clipboard — the field
              // -reported multiline corruption. The 50 ms empty-
              // clipboard timer must not fire in between: the ack
              // path owns the flush now.
              if (pendingCtrlV?.timer) {
                clearTimeout(pendingCtrlV.timer)
                pendingCtrlV.timer = null
              }
              void awaitClipboardAck(id, CLIPBOARD_ACK_TIMEOUT_MS).then(() =>
                flushPendingCtrlV(),
              )
              return
            }
          } catch {
            /* dropped — host clipboard stays unchanged but we still
               forward the keystroke; remote app pastes whatever was
               there before. */
          }
        }
      }
      flushPendingCtrlV()
    }

    const onKeyDown = (e: KeyboardEvent) => onKey(e, true)
    const onKeyUp = (e: KeyboardEvent) => onKey(e, false)
    // Alt-tab / minimize / OS steal: the matching keyups will never arrive —
    // release everything we're holding on the host NOW. Registered even
    // under Keyboard Lock (see createHeldInputTracker's doc).
    const onWindowBlurInput = () => releaseHeldInputs()
    const onVisibilityInput = () => {
      if (globalThis.document.visibilityState === 'hidden') releaseHeldInputs()
    }
    // FR-109 — Pointer Lock came or went: the control, Esc, a lost focus.
    // Leaving it sends the motion still gathered and lets go of any held
    // button where the pointer is, before moves turn absolute again (an
    // absolute button-up would throw the host's cursor to the old position).
    const onPointerLockChange = () => {
      const locked = globalThis.document.pointerLockElement === surface
      if (locked === relativeMouse.value) return
      if (!locked) {
        flushRel()
        relAcc.reset()
        // Release all held keys AND buttons while `relativeMouse.value` is
        // still true so held buttons release via `mouse_release` (in-place)
        // and held keys cannot stick when Pointer Lock exits via Esc / blur.
        releaseHeldInputs()
        // FR-109 P3 — the person left an auto-entered lock while the cursor
        // is still hidden (Esc): no re-entry on the next click until the
        // cursor shows again, or a hidden cursor would trap them.
        if (relativeMouseAuto.value) {
          relativeMouseAuto.value = false
          if (hostCursorHidden.value || hostCursorClipped.value) relativeAutoSuppressed = true
        }
      }
      relativeMouse.value = locked
    }

    // Disable the OS-native context menu so right-click forwards cleanly.
    function onContextMenu(ev: MouseEvent) {
      if (fromOverlayUi(ev)) return
      ev.preventDefault()
    }

    surface.addEventListener('pointermove', onPointerMove)
    // FR-1 P6 — where supported (Chromium), also sample at device rate:
    // pointerrawupdate fires between rAF-aligned pointermoves, so the
    // 8 ms coalescer always has the FRESHEST position even when the main
    // thread is busy compositing. Duplicate events are harmless
    // (latest-wins into pendingMove).
    if ('onpointerrawupdate' in surface) {
      surface.addEventListener(
        'pointerrawupdate',
        onPointerMove as EventListener,
      )
    }
    surface.addEventListener('pointerdown', onPointerDown)
    surface.addEventListener('pointerup', onPointerUp)
    surface.addEventListener('pointercancel', onPointerCancel)
    surface.addEventListener('pointerenter', onPointerEnter)
    surface.addEventListener('pointerleave', onPointerLeave)
    surface.addEventListener('wheel', onWheel, { passive: false })
    surface.addEventListener('contextmenu', onContextMenu)
    // Paste handler must be on `window` (or a focusable surface) —
    // attaching to `surface` only fires when surface itself is the
    // event target, which doesn't happen for keyboard-driven paste.
    // Window-level listener with our own pendingCtrlV gating means
    // we only intercept paste events that follow a deferred Ctrl+V.
    window.addEventListener('paste', onPaste)
    window.addEventListener('blur', onWindowBlurInput)
    document.addEventListener('visibilitychange', onVisibilityInput)
    document.addEventListener('pointerlockchange', onPointerLockChange)
    // rc.18: register on CAPTURE phase so we run BEFORE any focused
    // element's bubble-phase handlers. Combined with the per-handler
    // `stopPropagation` when pointer is inside, this stops a focused
    // nav-drawer item from receiving Enter/Space/etc. while the
    // operator is driving the remote. Outside the viewer the
    // stopPropagation is gated off, so normal browser shortcuts
    // (Tab navigation, Esc closing dialogs) still work.
    window.addEventListener('keydown', onKeyDown, { capture: true })
    window.addEventListener('keyup', onKeyUp, { capture: true })
    // FR-111 P4b-2 — pausing the keyboard lets go of what it holds on the
    // host: the key-ups of a chord held at that moment will go to the dialog.
    const stopPauseWatch = watch(keyboardPaused, (paused) => {
      if (paused) releaseHeldInputs()
    })
    const stopScaleModeWatch = watch(scaleMode, () => {
      releaseHeldInputs()
    })
    // 0.5.0 — Immediately release held keys/buttons & pointer lock when an
    // admin takes over control from a regular controller, or when an admin
    // releases takeover back to read-only watch.
    const stopTakeoverWatch = watch(
      () => (silentMonitor ? !adminTakeoverActive.value : adminTakenOver.value),
      (blocked) => {
        if (blocked) {
          releaseHeldInputs()
          exitRelativeMouse()
        }
      },
    )

    return () => {
      stopPauseWatch()
      stopScaleModeWatch()
      stopTakeoverWatch()
      if (benchSurface === surface) benchSurface = null
      surface.removeEventListener('pointermove', onPointerMove)
      if ('onpointerrawupdate' in surface) {
        surface.removeEventListener(
          'pointerrawupdate',
          onPointerMove as EventListener,
        )
      }
      surface.removeEventListener('pointerdown', onPointerDown)
      surface.removeEventListener('pointerup', onPointerUp)
      surface.removeEventListener('pointercancel', onPointerCancel)
      surface.removeEventListener('pointerenter', onPointerEnter)
      surface.removeEventListener('pointerleave', onPointerLeave)
      surface.removeEventListener('wheel', onWheel)
      surface.removeEventListener('contextmenu', onContextMenu)
      window.removeEventListener('paste', onPaste)
      if (longPressTimer !== null) clearTimeout(longPressTimer)
      if (pixelWheelIdle !== null) clearTimeout(pixelWheelIdle)
      // Release anything still held on the host BEFORE the channels close
      // (detach mid-chord must not leave a stuck modifier behind).
      releaseHeldInputs()
      clearHeldKeyHeartbeatTimer()
      if (activeReleaseHeldInputs === releaseHeldInputs) activeReleaseHeldInputs = null
      if (stopHeldKeyHeartbeat === clearHeldKeyHeartbeatTimer) stopHeldKeyHeartbeat = null
      if (controlsSink === stageControls) controlsSink = null
      window.removeEventListener('blur', onWindowBlurInput)
      document.removeEventListener('visibilitychange', onVisibilityInput)
      // FR-109 — the surface is going: so is its lock, and relative mode.
      document.removeEventListener('pointerlockchange', onPointerLockChange)
      exitRelativeMouse()
      if (relTimer !== null) {
        clearTimeout(relTimer)
        relTimer = null
      }
      relAcc.reset()
      relativeMouse.value = false
      relativeMouseAuto.value = false
      relativeAutoSuppressed = false
      swallowedButton = null
      if (relativeSurface === surface) relativeSurface = null
      // Same `capture: true` as the add — required for matching.
      window.removeEventListener('keydown', onKeyDown, { capture: true })
      window.removeEventListener('keyup', onKeyUp, { capture: true })
      // Drop any in-flight deferral; otherwise its 50 ms timer would
      // fire after teardown and call sendInput on a closed channel.
      if (pendingCtrlV?.timer) clearTimeout(pendingCtrlV.timer)
      pendingCtrlV = null
      if (moveTimer !== null) {
        clearTimeout(moveTimer)
        moveTimer = null
      }
      // A disconnect while fullscreen must not leave the Keyboard
      // Lock dangling (the stage may stay fullscreen briefly).
      disableKeyboardLock()
    }
  }

  /** Send the browser's clipboard text to the agent's OS clipboard.
   *  Fire-and-forget. Requires user gesture — `navigator.clipboard.
   *  readText()` throws in non-gesture contexts. Call from a button
   *  click handler. Resolves to `true` on best-effort send, `false`
   *  if the clipboard DC isn't open or reading the browser clipboard
   *  was blocked (e.g. permissions denied). */
  async function sendClipboardToAgent(): Promise<boolean> {
    const ch = channels.clipboard
    if (!ch || ch.readyState !== 'open') return false
    let text: string
    try {
      text = await globalThis.navigator.clipboard.readText()
    } catch {
      return false
    }
    try {
      // rc.44 — chunks large payloads to avoid SCTP `ErrChunk`.
      const { id } = sendClipboardWriteOverDc(ch, text)
      clipboardEchoGate.recordPushed(hashClipboardText(text))
      // v2 — wait for the agent's write-ack so the button's success
      // toast reflects the OS clipboard actually being written (1 s
      // timeout fallback keeps old agents on the fire-and-forget
      // semantics).
      if (supportsClipboardAck.value) {
        await awaitClipboardAck(id, CLIPBOARD_ACK_TIMEOUT_MS)
      }
      return true
    } catch {
      return false
    }
  }

  /** Request the agent's current clipboard text. Rejects with a
   *  timeout after 5 seconds if the agent doesn't reply. Call from a
   *  button click handler so the subsequent `navigator.clipboard.
   *  writeText()` has user-gesture permission. Resolves with the
   *  text; the caller is responsible for writing it to the browser
   *  clipboard (this lets the caller show a preview / paste into a
   *  specific field instead of always overwriting). */
  function getAgentClipboard(): Promise<string> {
    const ch = channels.clipboard
    if (!ch || ch.readyState !== 'open') {
      return Promise.reject(new Error('clipboard channel not open'))
    }
    const reqId = nextClipboardReqId++
    const msg = JSON.stringify({ t: 'clipboard:read', req_id: reqId })
    return new Promise<string>((resolve, reject) => {
      const timer = setTimeout(() => {
        pendingClipboardReads.delete(reqId)
        reject(new Error('agent did not respond to clipboard:read within 5s'))
      }, 5000)
      pendingClipboardReads.set(reqId, { resolve, reject, timer })
      try {
        ch.send(msg)
      } catch (e) {
        clearTimeout(timer)
        pendingClipboardReads.delete(reqId)
        reject(e instanceof Error ? e : new Error(String(e)))
      }
    })
  }

  /** v2 — rich clipboard read: like [`getAgentClipboard`] but also
   *  accepts an IMAGE or HTML reply when the host clipboard holds one
   *  and the agent advertises the matching cap. Resolves with a tagged
   *  union; `{kind:'text', text:''}` means the host clipboard is
   *  empty. Falls back to the text-only read against old agents. */
  async function getAgentClipboardRich(): Promise<
    | { kind: 'text'; text: string }
    | { kind: 'image'; blob: Blob; w: number; h: number }
    | { kind: 'html'; html: string; text: string }
    | { kind: 'native'; rtf: Uint8Array<ArrayBuffer>; html: string; text: string }
  > {
    const accept = [
      'text',
      ...(supportsClipboardImages.value ? ['image'] : []),
      ...(supportsClipboardHtml.value ? ['html'] : []),
      ...(canUseNativeClipboard.value ? ['native'] : []),
    ]
    if (accept.length === 1) {
      const text = await getAgentClipboard()
      return { kind: 'text', text }
    }
    const ch = channels.clipboard
    if (!ch || ch.readyState !== 'open') {
      throw new Error('clipboard channel not open')
    }
    const reqId = nextClipboardReqId++
    return new Promise((resolve, reject) => {
      // 15 s (vs the text read's 5 s): an 8 MiB PNG at a constrained
      // relay can legitimately take a while.
      const timer = setTimeout(() => {
        cleanup()
        reject(new Error('agent did not respond to clipboard:read within 15s'))
      }, 15_000)
      function cleanup() {
        clearTimeout(timer)
        pendingClipboardReads.delete(reqId)
        pendingClipboardRichReads.delete(reqId)
      }
      pendingClipboardReads.set(reqId, {
        resolve: (text) => {
          cleanup()
          resolve({ kind: 'text', text })
        },
        reject: (e) => {
          cleanup()
          reject(e)
        },
        timer,
      })
      pendingClipboardRichReads.set(reqId, {
        resolve: (content) => {
          cleanup()
          resolve(content)
        },
        reject: (e) => {
          cleanup()
          reject(e)
        },
      })
      try {
        ch.send(JSON.stringify({ t: 'clipboard:read', req_id: reqId, accept }))
      } catch (e) {
        cleanup()
        reject(e instanceof Error ? e : new Error(String(e)))
      }
    })
  }

  /** Upload a single `File` to the remote host's Downloads folder via
   *  the `files` data channel. Chunks at 64 KiB with backpressure on
   *  the SCTP buffer. Resolves with the final path + byte count
   *  reported by the agent. Rejects on agent error or DC close.
   *
   *  Internal — the public surface is `uploadFiles(files)` (queue) and
   *  the back-compat `uploadFile(file)` shim. Reads agent replies via
   *  the persistent `files` DC listener registered at channel-create
   *  time (see `filesRegistry`). */
  /**
   * Sentinel "DC closed mid-upload" error. The resume wrapper
   * catches THIS specifically and retries; any other Error
   * propagates straight to the caller.
   */
  const CHANNEL_CLOSED_TAG = '__rc19_channel_closed__'
  function makeChannelClosedError(file: File, offset: number): Error {
    const pct = file.size === 0 ? 100 : Math.round((offset / file.size) * 100)
    const err = new Error(
      `files channel closed mid-upload at ${pct}% (${offset}/${file.size} bytes). ` +
        `Most likely the remote agent restarted (auto-update / crash / network drop).`
    )
    ;(err as Error & { [k: string]: unknown })[CHANNEL_CLOSED_TAG] = true
    return err
  }
  function isChannelClosedError(e: unknown): boolean {
    return !!(e && typeof e === 'object' && (e as Record<string, unknown>)[CHANNEL_CLOSED_TAG])
  }

  /**
   * Inner pump — sends raw chunks from `file.slice(startOffset)` over
   * the LIVE `channels.files` DC (re-read every invocation, NOT
   * captured at construction). Throws a channel-closed sentinel when
   * the DC dies; caller handles retry via `uploadOneResumable`.
   * Sends the terminal `files:end` envelope on success.
   *
   * Used by both the first attempt (after `files:begin`) and every
   * resume attempt (after `files:resumed`).
   */
  async function innerPump(
    file: File,
    startOffset: number,
    wireId: string,
    rowId: string,
    expectedCh: RTCDataChannel,
    fileSha256?: string,
    onEndSent?: () => void,
  ): Promise<void> {
    const CHUNK = 16 * 1024
    let offset = startOffset
    const isCancelled = () => {
      const e = filesRegistry.get(wireId)
      return !e || e.status === 'settled'
    }
    while (offset < file.size) {
      if (isCancelled()) return
      const ch = channels.files
      if (!ch || ch !== expectedCh || ch.readyState !== 'open') {
        throw makeChannelClosedError(file, offset)
      }
      while (ch.bufferedAmount > 4 * 1024 * 1024) {
        if (channels.files !== expectedCh || ch.readyState !== 'open') {
          throw makeChannelClosedError(file, offset)
        }
        if (isCancelled()) return
        await new Promise((r) => setTimeout(r, 20))
      }
      const end = Math.min(offset + CHUNK, file.size)
      const slice = file.slice(offset, end)
      const buf = await slice.arrayBuffer()
      const ch2 = channels.files
      if (!ch2 || ch2 !== expectedCh || ch2.readyState !== 'open') {
        throw makeChannelClosedError(file, offset)
      }
      if (isCancelled()) return
      try {
        ch2.send(buf)
      } catch {
        throw makeChannelClosedError(file, offset)
      }
      offset = end
      patchTransfer(rowId, { status: 'running', bytes: offset })
    }
    if (isCancelled()) return
    const ch = channels.files
    if (!ch || ch !== expectedCh || ch.readyState !== 'open') {
      throw makeChannelClosedError(file, offset)
    }
    try {
      const endMsg: Record<string, unknown> = { t: 'files:end', id: wireId }
      if (fileSha256) endMsg.sha256 = fileSha256
      ch.send(JSON.stringify(endMsg))
      onEndSent?.()
    } catch {
      throw makeChannelClosedError(file, offset)
    }
  }

  /**
   * Wait until the WebRTC peer is back in `connected` phase OR the
   * reconnect ladder gives up (phase transitions to 'error' or
   * 'closed'). Resolves true on connected, false on terminal.
   * Cancelled by `onBeforeUnmount` via the same `stop` registry as
   * the rest of the composable.
   */
  function waitForConnected(
    timeoutMs: number = 30_000,
    expectedDisconnectGen?: number,
  ): Promise<boolean> {
    if (expectedDisconnectGen !== undefined && disconnectGeneration !== expectedDisconnectGen) {
      return Promise.resolve(false)
    }
    if (phase.value === 'connected') return Promise.resolve(true)
    if (phase.value === 'closed' || phase.value === 'error' || phase.value === 'idle') {
      return Promise.resolve(false)
    }
    // rc.23 — pass `Number.POSITIVE_INFINITY` to wait indefinitely
    // for the next 'connected' transition. `setTimeout(fn, Infinity)`
    // is implementation-defined (most engines clamp to ~2^31-1 ms
    // ≈ 25 days) so we just skip the timer instead. The settle path
    // is the phase watcher below — phases 'closed' / 'error' / 'idle'
    // still resolve false so the caller can detect operator-cancel.
    return new Promise((resolve) => {
      const wantTimer = Number.isFinite(timeoutMs)
      const timer = wantTimer
        ? setTimeout(() => {
            stop()
            resolve(false)
          }, timeoutMs)
        : null
      const stop = watch(
        phase,
        (p) => {
          if (expectedDisconnectGen !== undefined && disconnectGeneration !== expectedDisconnectGen) {
            if (timer !== null) clearTimeout(timer)
            stop()
            resolve(false)
            return
          }
          if (p === 'connected') {
            if (timer !== null) clearTimeout(timer)
            stop()
            resolve(true)
          } else if (p === 'closed' || p === 'error' || p === 'idle') {
            if (timer !== null) clearTimeout(timer)
            stop()
            resolve(false)
          }
        },
        { immediate: false }
      )
    })
  }

  function waitForFilesChannel(
    timeoutMs: number = Number.POSITIVE_INFINITY,
    pollIntervalMs: number = 250,
    expectedDisconnectGen?: number,
  ): Promise<boolean> {
    if (expectedDisconnectGen !== undefined && disconnectGeneration !== expectedDisconnectGen) {
      return Promise.resolve(false)
    }
    if (channels.files && channels.files.readyState === 'open') {
      return Promise.resolve(true)
    }
    if (phase.value === 'closed' || phase.value === 'error' || phase.value === 'idle') {
      return Promise.resolve(false)
    }
    return new Promise((resolve) => {
      const wantTimer = Number.isFinite(timeoutMs)
      let settled = false
      const finish = (ok: boolean) => {
        if (settled) return
        settled = true
        if (timer !== null) clearTimeout(timer)
        clearInterval(poll)
        resolve(ok)
      }
      const timer = wantTimer ? setTimeout(() => finish(false), timeoutMs) : null
      const poll = setInterval(() => {
        if (expectedDisconnectGen !== undefined && disconnectGeneration !== expectedDisconnectGen) {
          finish(false)
          return
        }
        if (channels.files && channels.files.readyState === 'open') {
          finish(true)
          return
        }
        // Operator-disconnect / fatal error terminates the wait.
        if (phase.value === 'closed' || phase.value === 'error' || phase.value === 'idle') {
          finish(false)
        }
      }, pollIntervalMs)
    })
  }

  /**
   * rc.19 P5: resume-capable wrapper around `innerPump`. First
   * attempt sends `files:begin`; subsequent attempts send
   * `files:resume { id, offset: entry.bytesAcked }` and re-pump
   * from the agent's accepted offset. Up to 6 attempts (matches
   * RC_RECONNECT_LADDER_MS.length); on exhaustion sends
   * `files:cancel` so the agent cleans its staging dir immediately.
   *
   * Pre-rc.19 behaviour preserved for non-resume agents: the
   * `supportsResume.value === false` branch falls through to a
   * single fresh-begin attempt with the original fail-fast error.
   */
  function isTerminalFileTransferError(errMsg: string): boolean {
    return /cancelled|canceled|revoked|insufficient disk space|symlink|sha-256|sha256|not a regular file|no such file|permission denied|refused|disabled|exceeds|denylist|not available/i.test(
      errMsg,
    )
  }

  function uploadOne(
    file: File,
    relPath?: string,
    destPath?: string,
    options?: { childConnections?: number; reuseRowId?: string; copySignal?: AbortSignal },
  ): Promise<{ path: string; bytes: number }> {
    // Parent binary frames carry no transfer ID. A second files:begin would
    // replace the host's writer. The registry retains the first upload across
    // hashing, reconnects and child negotiation until it settles or falls back.
    for (const active of filesRegistry.values()) {
      if (active.kind === 'upload' && active.status !== 'settled') {
        return Promise.reject(new Error(rcT('remote.copy.busy')))
      }
    }
    const signal = options?.copySignal
    if (signal && (signal.aborted || !fileCopySession.value || relPath || !destPath || !copyDirectory(destPath))) {
      return Promise.reject(new Error('invalid file copy destination'))
    }
    const initialCh = channels.files
    if (!initialCh || initialCh.readyState !== 'open') {
      return Promise.reject(new Error('files channel not open'))
    }
    const rowId =
      options?.reuseRowId ??
      `up-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`
    let wireId = rowId
    const requestedUploadChildren = clampUploadChildConnections(
      options?.childConnections ??
        (concurrentUploadChildren.value > 0
          ? concurrentUploadChildren.value
          : readStoredUploadChildConnections()),
    )
    const sid = sessionId.value
    const agentId = lastConnectArgs?.agentId ?? agent?.value?.id ?? null
    const userId = opts?.userId?.() ?? null
    if (
      !signal && requestedUploadChildren >= 1 &&
      !externalMode &&
      !sharedMode &&
      !fileChildRevoked.value &&
      sid &&
      agentId &&
      userId &&
      channels.control?.readyState === 'open'
    ) {
      return uploadFileWithChildren({
        id: rowId,
        file,
        relPath,
        destPath,
        childCount: requestedUploadChildren,
        sid,
        agentId,
        userId,
      })
    }

    const originGen = disconnectGeneration
    const originAgentId = lastConnectArgs?.agentId ?? agent?.value?.id ?? null

    const uploading = new Promise<{ path: string; bytes: number }>((resolve, reject) => {
      let wakeDcClosed: (() => void) | null = null
      const entry: UploadEntry = {
        kind: 'upload',
        status: 'pending',
        resolve,
        reject,
        bytesAcked: 0,
        file,
        relPath,
        destPath,
        copyDestination: signal ? destPath : undefined,
        transferRowId: rowId,
        onDcClosed: () => {
          const w = wakeDcClosed
          wakeDcClosed = null
          w?.()
        },
      }
      filesRegistry.set(wireId, entry)
      if (!options?.reuseRowId) {
        pushTransfer({
          id: rowId,
          kind: 'upload',
          name: relPath ?? file.name,
          bytes: 0,
          total: file.size,
          status: 'queued',
        })
      } else {
        patchTransfer(rowId, { status: 'running', bytes: 0, total: file.size, error: undefined })
      }

      const localFail = (err: Error) => {
        const settled = settleEntry(wireId)
        if (settled) {
          patchTransfer(rowId, { status: 'error', error: err.message })
          settled.reject(err)
        }
      }

      function sendBegin(ch: RTCDataChannel, activeWireId: string): boolean {
        try {
          if (ch.readyState !== 'open') {
            throw makeChannelClosedError(file, 0)
          }
          const beginMsg: Record<string, unknown> = {
            t: 'files:begin',
            id: activeWireId,
            name: file.name,
            size: file.size,
            mime: file.type || undefined,
          }
          if (relPath) beginMsg.rel_path = relPath
          if (destPath) beginMsg.dest_path = destPath
          ch.send(JSON.stringify(beginMsg))
          return true
        } catch (e) {
          if (isChannelClosedError(e)) throw e
          localFail(e instanceof Error ? e : new Error(String(e)))
          return false
        }
      }

      function sendResume(
        ch: RTCDataChannel,
        activeWireId: string,
        offset: number,
        sha256Prefix?: string,
      ): Promise<ResumeReply> {
        return new Promise<ResumeReply>((resolveResume, rejectResume) => {
          const timer = setTimeout(() => {
            pendingResumePromises.delete(activeWireId)
            rejectResume(new Error('files:resumed timeout'))
          }, 30_000)
          pendingResumePromises.set(activeWireId, {
            channel: ch,
            resolve: resolveResume,
            reject: rejectResume,
            timer,
          })
          try {
            if (channels.files !== ch || ch.readyState !== 'open') {
              throw makeChannelClosedError(file, offset)
            }
            const msg: Record<string, unknown> = { t: 'files:resume', id: activeWireId, offset }
            if (sha256Prefix) msg.sha256_prefix = sha256Prefix
            ch.send(JSON.stringify(msg))
          } catch (e) {
            clearTimeout(timer)
            pendingResumePromises.delete(activeWireId)
            rejectResume(e instanceof Error ? e : new Error(String(e)))
          }
        })
      }

      function sendCancelBestEffort(activeWireId: string): void {
        const ch = channels.files
        if (!ch || ch.readyState !== 'open') return
        try {
          ch.send(JSON.stringify({ t: 'files:cancel', id: activeWireId }))
        } catch {
          /* DC closed between check and send — agent's 24h sweep cleans the partial */
        }
      }

      function rebindFreshWireId(): string | null {
        if ((entry.status as string) === 'settled') return null
        const prevWireId = wireId
        const nextWireId = `${rowId}-f${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`
        filesRegistry.delete(prevWireId)
        wireId = nextWireId
        entry.bytesAcked = 0
        filesRegistry.set(wireId, entry)
        return nextWireId
      }

      const MAX_ATTEMPTS = Number.POSITIVE_INFINITY
      let attempt = 0
      let needsFreshBegin = true
      let endSent = false
      let fileSha256: string | undefined

      const waitPostEndAckOrDrop = (expectedCh: RTCDataChannel): Promise<void> => {
        if (entry.status === 'settled') return Promise.resolve()
        if (
          entry.status === 'pending-resume'
          || !channels.files
          || channels.files !== expectedCh
          || expectedCh.readyState !== 'open'
        ) {
          return Promise.reject(makeChannelClosedError(file, entry.bytesAcked))
        }
        return new Promise<void>((res, rej) => {
          wakeDcClosed = () => {
            if (entry.status === 'settled') {
              res()
            } else {
              rej(makeChannelClosedError(file, entry.bytesAcked))
            }
          }
        })
      }

      const isEntrySettled = () => (entry.status as string) === 'settled'
      const isSameSession = () => {
        if (disconnectGeneration !== originGen) return false
        const curAgent = lastConnectArgs?.agentId ?? agent?.value?.id ?? null
        if (originAgentId && curAgent && curAgent !== originAgentId) return false
        return true
      }

      const runOnce = async (): Promise<void> => {
        if (isEntrySettled()) return
        if (!isSameSession()) {
          localFail(new Error('disconnected or switched remote session'))
          return
        }
        if (!fileSha256) {
          fileSha256 = await hashBlobSha256Hex(file)
          entry.expectedSha256 = fileSha256
          if (isEntrySettled()) return
          if (!isSameSession()) {
            localFail(new Error('disconnected or switched remote session'))
            return
          }
        }

        let startOffset = 0
        const attemptCh = channels.files
        if (!attemptCh || attemptCh.readyState !== 'open') {
          throw makeChannelClosedError(file, entry.bytesAcked)
        }
        entry.channel = attemptCh

        if (needsFreshBegin) {
          if (entry.copyDestination) {
            // The host can fall back to Downloads. Wait for its resolved path
            // before sending the first byte, including for empty files.
            const accepted = new Promise<string>(resolve => {
              entry.onAccepted = resolve
              wakeDcClosed = () => resolve('')
            })
            if (!sendBegin(attemptCh, wireId)) return
            const path = await accepted
            if (isEntrySettled()) return
            if (!inCopyDirectory(path, entry.copyDestination)) {
              sendCancelBestEffort(wireId)
              localFail(new Error('destination folder changed or is unavailable'))
              return
            }
            entry.onAccepted = undefined
            wakeDcClosed = null
          } else if (!sendBegin(attemptCh, wireId)) return
          needsFreshBegin = false
          entry.status = 'pending'
          patchTransfer(rowId, { status: 'running', bytes: 0, error: undefined })
        } else {
          patchTransfer(rowId, {
            status: 'reconnecting',
            error: `attempt ${attempt + 1}`,
          })
          entry.status = 'pending'
          const requested = entry.bytesAcked
          const reqPrefixSha =
            requested > 0 ? await hashBlobSha256Hex(file, requested) : undefined
          if (isEntrySettled()) return
          if (!isSameSession()) {
            localFail(new Error('disconnected or switched remote session'))
            return
          }
          if ((entry.status as string) !== 'pending') {
            throw makeChannelClosedError(file, entry.bytesAcked)
          }
          const chResume = channels.files
          if (!chResume || chResume !== attemptCh || chResume.readyState !== 'open') {
            throw makeChannelClosedError(file, entry.bytesAcked)
          }
          let reply: ResumeReply
          try {
            reply = await sendResume(chResume, wireId, requested, reqPrefixSha)
          } catch (resumeErr) {
            if (isEntrySettled()) return
            const resumeErrMsg = resumeErr instanceof Error ? resumeErr.message : String(resumeErr)
            if (
              isChannelClosedError(resumeErr) ||
              /closed|timeout|in-flight/i.test(resumeErrMsg)
            ) {
              throw makeChannelClosedError(file, entry.bytesAcked)
            }
            if (endSent) {
              // `files:end` was already transmitted before the drop and the agent
              // has neither a partial nor a completion receipt (e.g. restarted
              // after committing). Do NOT silently start a duplicate fresh upload.
              throw new Error(
                'upload finished sending but completion confirmation was lost after reconnect; verify destination before retrying',
              )
            }
            const liveCh = channels.files
            if (!liveCh || liveCh !== attemptCh || liveCh.readyState !== 'open') {
              throw makeChannelClosedError(file, entry.bytesAcked)
            }
            // Agent rejected resume (e.g. restarted & partial missing) — fall
            // back cleanly to a fresh `files:begin` with a new wire id.
            sendCancelBestEffort(wireId)
            if (!rebindFreshWireId()) return
            needsFreshBegin = true
            if (!sendBegin(liveCh, wireId)) return
            needsFreshBegin = false
            entry.status = 'pending'
            patchTransfer(rowId, { status: 'running', bytes: 0, error: undefined })
            reply = { acceptedOffset: 0 }
          }
          if (isEntrySettled()) return
          if (reply.acceptedOffset > 0 && reply.prefixSha256) {
            const localPrefixSha = await hashBlobSha256Hex(file, reply.acceptedOffset)
            if (isEntrySettled()) return
            if (!isSameSession()) {
              localFail(new Error('disconnected or switched remote session'))
              return
            }
            if ((entry.status as string) !== 'pending' || channels.files !== attemptCh) {
              throw makeChannelClosedError(file, entry.bytesAcked)
            }
            if (localPrefixSha !== reply.prefixSha256.toLowerCase()) {
              const liveCh = channels.files
              if (!liveCh || liveCh !== attemptCh || liveCh.readyState !== 'open') {
                throw makeChannelClosedError(file, entry.bytesAcked)
              }
              // Corrupt on-disk partial detected — cancel and cleanly restart from 0.
              sendCancelBestEffort(wireId)
              if (!rebindFreshWireId()) return
              needsFreshBegin = true
              if (!sendBegin(liveCh, wireId)) return
              needsFreshBegin = false
              entry.status = 'pending'
              patchTransfer(rowId, { status: 'running', bytes: 0, error: undefined })
              reply = { acceptedOffset: 0 }
            }
          }
          startOffset = reply.acceptedOffset
          entry.bytesAcked = startOffset
          patchTransfer(rowId, { status: 'running', bytes: startOffset, error: undefined })
        }
        await innerPump(file, startOffset, wireId, rowId, attemptCh, fileSha256, () => {
          endSent = true
        })
        // Stay alive until files:complete settles the entry OR the DC drops
        // between files:end and files:complete (fixes hung upload promise).
        await waitPostEndAckOrDrop(attemptCh)
      }

      const runResumable = async (): Promise<void> => {
        while (attempt < MAX_ATTEMPTS) {
          try {
            await runOnce()
            return
          } catch (err) {
            if (isEntrySettled()) return
            const canRetry = !signal && supportsResume.value && isChannelClosedError(err) && isSameSession()
            if (!canRetry) {
              localFail(err instanceof Error ? err : new Error(String(err)))
              return
            }
            patchTransfer(rowId, {
              status: 'reconnecting',
              error: `attempt ${attempt + 1}`,
            })
            const backoffMs =
              attempt < RC_RECONNECT_LADDER_MS.length
                ? RC_RECONNECT_LADDER_MS[attempt]
                : RC_RECONNECT_STEADY_MS
            await new Promise((r) => setTimeout(r, backoffMs))
            if (isEntrySettled()) return
            if (!isSameSession()) {
              localFail(new Error('disconnected or switched remote session'))
              return
            }
            const connected = await waitForConnected(Number.POSITIVE_INFINITY, originGen)
            if (!connected || !isSameSession()) {
              localFail(new Error('reconnect wait returned without connecting (defensive)'))
              return
            }
            if (isEntrySettled()) return
            const fileChanOpen = await waitForFilesChannel(
              Number.POSITIVE_INFINITY,
              250,
              originGen,
            )
            if (!fileChanOpen || !isSameSession()) {
              localFail(new Error('file channel did not re-open (operator disconnect?)'))
              return
            }
            attempt += 1
          }
        }
        sendCancelBestEffort(wireId)
        localFail(new Error('resumable upload exited the infinite-retry loop unexpectedly'))
      }

      void runResumable().catch((err: unknown) => {
        localFail(err instanceof Error ? err : new Error(String(err)))
      })
    })
    if (!signal) return uploading
    const abort = () => cancelUpload(rowId)
    signal.addEventListener('abort', abort, { once: true })
    return uploading.finally(() => signal.removeEventListener('abort', abort))
  }

  /** Public single-file upload — back-compat shim retained so existing
   *  E2E tests + 0.2.x call sites keep working. New code should call
   *  `uploadFiles([file])` directly. */
  function uploadFile(
    file: File,
    options?: { childConnections?: number; destPath?: string; relPath?: string },
  ): Promise<{ path: string; bytes: number }> {
    return uploadOne(file, options?.relPath, options?.destPath, {
      childConnections: options?.childConnections,
    })
  }

  // --------------------------------------------------------------
  // Downloads (host → browser) — Phase 2 of file-DC v2.

  // Hard cap on the Blob fallback path (no showSaveFilePicker) so a
  // misbehaving server can't OOM the tab by streaming gigabytes of
  // chunks into memory. Single-file downloads come with size up-front
  // (in files:offer); we can refuse early. Folder zips (Phase 4) ride
  // a Chrome-only path that bypasses this entirely.
  const DOWNLOAD_BLOB_HARD_CAP = 2 * 1024 * 1024 * 1024 // 2 GiB
  // Cap outstanding un-flushed disk write buffers on streaming downloads so a
  // stalled/slow local disk sink cannot OOM the renderer tab.
  const DOWNLOAD_STREAM_INFLIGHT_CAP = 64 * 1024 * 1024 // 64 MiB

  function abortDownloadStreamCap(entry: DownloadEntry) {
    const id = activeDownloadId
    const msg = 'local disk write queue exceeded 64 MiB memory bound'
    entry.writeError = new Error(msg)
    if (id) {
      const ch = channels.files
      if (ch && ch.readyState === 'open') {
        try { ch.send(JSON.stringify({ t: 'files:cancel', id })) } catch { /* dropped */ }
      }
      const settled = settleEntry(id)
      if (settled?.kind === 'download') {
        if (!settled.skipFinalize) {
          patchTransfer(settled.transferRowId || id, { status: 'error', error: msg })
          void settled.writeChain
            .catch(() => {})
            .then(() => settled.writable?.abort(msg).catch(() => {}))
        }
        settled.onDcClosed?.()
        settled.reject(new Error(msg))
      }
      activeDownloadId = null
    }
  }

  /** Append one binary chunk to a download entry's sink. Tracks total
   *  bytes for the Transfers panel + enforces memory caps on both streaming
   *  write queues and the Blob-fallback accumulator. */
  function appendDownloadChunk(entry: DownloadEntry, buf: ArrayBuffer, fromWriteChain = false) {
    if (entry.status === 'settled') return
    entry.segmentHasher.update(buf)
    entry.segmentBytes += buf.byteLength
    entry.bytesReceived += buf.byteLength
    patchTransfer(entry.transferRowId || (activeDownloadId ?? ''), {
      status: 'running',
      bytes: entry.bytesReceived,
    })
    if (entry.saveMode === 'stream' && entry.writable) {
      const w = entry.writable
      if (fromWriteChain) {
        return w.write(buf)
      }
      const nextQueued = (entry.pendingWriteBytes ?? 0) + buf.byteLength
      entry.pendingWriteBytes = nextQueued
      if (nextQueued > DOWNLOAD_STREAM_INFLIGHT_CAP) {
        abortDownloadStreamCap(entry)
        return
      }
      const chunkLen = buf.byteLength
      entry.writeChain = entry.writeChain
        .then(async () => {
          if (entry.status === 'settled' || entry.writeError) return
          await w.write(buf)
        })
        .catch((e: unknown) => {
          if (!entry.writeError) {
            entry.writeError = e instanceof Error ? e : new Error(String(e))
          }
        })
        .finally(() => {
          entry.pendingWriteBytes = Math.max(0, (entry.pendingWriteBytes ?? 0) - chunkLen)
        })
    } else if (entry.saveMode === 'blob') {
      if (entry.bytesReceived > DOWNLOAD_BLOB_HARD_CAP) {
        const id = activeDownloadId
        if (id) {
          const ch = channels.files
          if (ch && ch.readyState === 'open') {
            try { ch.send(JSON.stringify({ t: 'files:cancel', id })) } catch { /* dropped */ }
          }
          const settled = settleEntry(id)
          if (settled?.kind === 'download') {
            const msg = `download exceeds ${Math.round(DOWNLOAD_BLOB_HARD_CAP / (1024 * 1024 * 1024))} GiB browser-memory cap (use Chrome for streaming downloads)`
            patchTransfer(settled.transferRowId || id, { status: 'error', error: msg })
            settled.onDcClosed?.()
            settled.reject(new Error(msg))
          }
          activeDownloadId = null
        }
        return
      }
      entry.blobs.push(buf)
    }
  }

  /** Close the writable (Chrome streaming) OR concatenate the Blob
   *  parts and trigger an `<a download>` click (Firefox/Safari
   *  fallback). Resolves once the bytes are durable. */
  async function finalizeDownload(entry: DownloadEntry, totalBytes: number): Promise<void> {
    if (entry.saveMode === 'stream' && entry.writable) {
      await entry.writable.close()
      return
    }
    if (entry.saveMode === 'blob') {
      const blob = new Blob(entry.blobs, { type: entry.mime || 'application/octet-stream' })
      const url = URL.createObjectURL(blob)
      try {
        const a = document.createElement('a')
        a.href = url
        a.download = entry.suggestedName || entry.name || 'download.bin'
        a.style.display = 'none'
        document.body.appendChild(a)
        a.click()
        document.body.removeChild(a)
      } finally {
        // Schedule the URL revoke after the browser has had a tick
        // to start the download.
        setTimeout(() => URL.revokeObjectURL(url), 1_000)
      }
      // Free the chunks regardless of success.
      entry.blobs = []
      // Sanity: don't surface a totalBytes mismatch as an error here;
      // the agent already locked the count via files:eof.
      void totalBytes
      return
    }
    // 'pending' should never reach here (files:offer flips it to
    // 'blob' as a fallback); guard anyway.
    throw new Error('download finalised in unexpected save mode')
  }

  async function ensureFileChildRegistered(): Promise<{
    pair: CryptoKeyPair
    publicKeyB64: string
  }> {
    if (fileChildKeyPair && fileChildRegistered) return fileChildKeyPair
    if (fileChildRegistrationPromise) return fileChildRegistrationPromise
    fileChildRegistrationPromise = (async () => {
      try {
        const ctrl = channels.control
        if (!ctrl || ctrl.readyState !== 'open') {
          throw new Error('control channel not open for file child registration')
        }
        if (!fileChildKeyPair) {
          fileChildKeyPair = await generateEphemeralFileChildKeyPair()
        }
        if (!fileChildRegistered) {
          await new Promise<void>((resolve, reject) => {
            const timer = setTimeout(() => {
              pendingChildRegister = null
              reject(new Error('rc:file.child.register.ack timed out'))
            }, 15_000)
            pendingChildRegister = { resolve, reject, timer }
            try {
              ctrl.send(
                JSON.stringify({
                  t: 'rc:file.child.register',
                  key: fileChildKeyPair!.publicKeyB64,
                }),
              )
            } catch (e) {
              clearTimeout(timer)
              pendingChildRegister = null
              reject(e instanceof Error ? e : new Error(String(e)))
            }
          })
        }
        return fileChildKeyPair
      } finally {
        fileChildRegistrationPromise = null
      }
    })()
    return fileChildRegistrationPromise
  }

  function probeFileMetadata(
    probeId: string,
    path: string,
  ): Promise<{ name: string; size: number | null; mime?: string; etag?: string }> {
    const ch = channels.files
    if (!ch || ch.readyState !== 'open') {
      return Promise.reject(new Error('files channel not open'))
    }
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        pendingProbePromises.delete(probeId)
        reject(new Error('file size probe timed out'))
      }, 15_000)
      pendingProbePromises.set(probeId, { channel: ch, resolve, reject, timer })
      try {
        ch.send(JSON.stringify({ t: 'files:get', id: probeId, path, offset: 0, length: 0 }))
      } catch (e) {
        clearTimeout(timer)
        pendingProbePromises.delete(probeId)
        reject(e instanceof Error ? e : new Error(String(e)))
      }
    })
  }

  function sleepAbortable(ms: number, signal: AbortSignal): Promise<void> {
    if (signal.aborted) return Promise.resolve()
    return new Promise((resolve) => {
      const onAbort = () => {
        clearTimeout(timer)
        resolve()
      }
      const timer = setTimeout(() => {
        signal.removeEventListener('abort', onAbort)
        resolve()
      }, ms)
      signal.addEventListener('abort', onAbort, { once: true })
    })
  }

  function reserveFileChild(
    sid: string,
    transferId: string,
    direction: 'download' | 'upload' = 'download',
  ): Promise<string> {
    if (fileChildRevoked.value) {
      return Promise.reject(new Error('file child capability revoked'))
    }
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        const q = pendingChildReserve.get(transferId)
        if (q) {
          const idx = q.findIndex((w) => w.timer === timer)
          if (idx >= 0) q.splice(idx, 1)
          if (q.length === 0) pendingChildReserve.delete(transferId)
        }
        reject(new Error('rc:file.child.reserved timed out'))
      }, 15_000)
      const q = pendingChildReserve.get(transferId) ?? []
      q.push({ resolve, reject, timer })
      pendingChildReserve.set(transferId, q)
      ws.sendRaw({
        t: 'rc:file.child.reserve',
        session_id: sid,
        transfer_id: transferId,
        direction,
      })
    })
  }

  function prepareFileChild(
    childId: string,
    transferId: string,
    direction: 'download' | 'upload' = 'download',
  ): Promise<void> {
    if (fileChildRevoked.value) {
      return Promise.reject(new Error('file child capability revoked'))
    }
    const ctrl = channels.control
    if (!ctrl || ctrl.readyState !== 'open') {
      return Promise.reject(new Error('control channel not open'))
    }
    if (pendingChildPrepare.has(childId)) {
      return Promise.reject(new Error(`duplicate file child id ${childId}`))
    }
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        pendingChildPrepare.delete(childId)
        reject(new Error('rc:file.child.prepare.ack timed out'))
      }, 15_000)
      pendingChildPrepare.set(childId, { transferId, resolve, reject, timer })
      try {
        ctrl.send(
          JSON.stringify({
            t: 'rc:file.child.prepare',
            child_id: childId,
            transfer_id: transferId,
            direction,
          }),
        )
      } catch (e) {
        clearTimeout(timer)
        pendingChildPrepare.delete(childId)
        reject(e instanceof Error ? e : new Error(String(e)))
      }
    })
  }

  async function uploadFileWithChildren(args: {
    id: string
    file: File
    relPath?: string
    destPath?: string
    childCount: number
    sid: string
    agentId: string
    userId: string
  }): Promise<{ path: string; bytes: number }> {
    const { id, file, relPath, destPath, childCount, sid, agentId, userId } = args
    const MAX_STRIPE_ATTEMPTS = 3
    const STRIPE_RETRY_BACKOFF_MS = [500, 1500]
    const CHILD_NEGOTIATION_TIMEOUT_MS = 30_000
    const originGen = disconnectGeneration
    let attemptAborted = false
    const transferAbort = new AbortController()
    let stripePromises: Array<Promise<unknown>> = []
    pushTransfer({
      id,
      kind: 'upload',
      name: relPath ?? file.name,
      bytes: 0,
      total: file.size,
      status: 'queued',
    })
    let cancelledByOperator = false
    let outerReject: ((err: Error) => void) | null = null
    const cancelPromise = new Promise<never>((_, reject) => {
      outerReject = reject
    })
    filesRegistry.set(id, {
      kind: 'upload',
      status: 'pending',
      resolve: () => {},
      reject: (err: Error) => {
        if (/cancelled|canceled/i.test(err.message)) {
          cancelledByOperator = true
        }
        outerReject?.(err)
      },
      bytesAcked: 0,
      file,
      relPath,
      destPath,
      transferRowId: id,
    })

    const eofSentStripes = new Set<number>()
    try {
      const totalSize = file.size
      const sha256 = await hashBlobSha256Hex(file)
      const keyMat = await ensureFileChildRegistered()
      const actualChildren = Math.min(childCount, Math.max(1, totalSize))
      const base = totalSize === 0 ? 0 : Math.floor(totalSize / actualChildren)
      const rem = totalSize === 0 ? 0 : totalSize % actualChildren
      let totalSent = 0
      let completedResult: { path: string; bytes: number; sha256: string } | null = null

      patchTransfer(id, {
        status: 'running',
        total: totalSize,
        bytes: 0,
      })

      type ChildUploadHandle = {
        childId: string
        filesDc: RTCDataChannel
        childPc: RTCPeerConnection
      }

      const runOneUploadStripeAttempt = async (
        idx: number,
        offset: number,
        length: number,
        stripeAttempt: number,
      ): Promise<ChildUploadHandle> => {
        if (attemptAborted || cancelledByOperator || fileChildRevoked.value || disconnectGeneration !== originGen) {
          throw new Error(cancelledByOperator ? 'cancelled by operator' : 'child upload aborted')
        }
        const stripeId = stripeAttempt === 0 ? `${id}-s${idx}` : `${id}-s${idx}-r${stripeAttempt}`
        const childId = await reserveFileChild(sid, id, 'upload')
        if (attemptAborted || cancelledByOperator || fileChildRevoked.value || disconnectGeneration !== originGen) {
          throw new Error(cancelledByOperator ? 'cancelled by operator' : 'child upload aborted')
        }
        await prepareFileChild(childId, id, 'upload')
        if (fileChildRevoked.value) {
          throw new Error('file child capability revoked')
        }
        if (attemptAborted || cancelledByOperator || disconnectGeneration !== originGen) {
          throw new Error(cancelledByOperator ? 'cancelled by operator' : 'child upload aborted')
        }
        const childPc = new RTCPeerConnection({
          iceServers: lastIceServers as RTCIceServer[],
          bundlePolicy: 'max-bundle',
        })
        const filesDc = childPc.createDataChannel('files', { ordered: true })
        filesDc.binaryType = 'arraybuffer'
        try {
          filesDc.bufferedAmountLowThreshold = 64 * 1024
        } catch {
          /* ignore if unsupported in mock */
        }

        let attemptSent = 0
        const rcCheckpoints = createTransferCheckpointStore()
        try {
          return await new Promise<ChildUploadHandle>((resolveStripe, rejectStripe) => {
            // Adaptive credit/RTT-driven stripe pacing (8 MiB/s initial, scales up to 64 MiB/s
            // on healthy links, backs off to 1 MiB/s on receiver window halving or SCTP pressure).
            const UPLOAD_STRIPE_BUFFERED_HIGH_BYTES = 256 * 1024
            const pacer = new AdaptiveStripePacer(performance.now())
            let settled = false
            let stripeSent = 0
            let allowedBytes = 0
            let chunkBytes = 16 * 1024
            let eofSent = false
            let pumping = false
            let lastCheckpointBytes = 0

            let offerSent = false
            const pendingLocalIce: RTCIceCandidateInit[] = []
            let negotiationTimer: ReturnType<typeof setTimeout> | null = setTimeout(() => {
              failStripe(new Error(`child upload stripe ${idx} negotiation timed out`))
            }, CHILD_NEGOTIATION_TIMEOUT_MS)
            const clearNegotiationTimer = () => {
              if (negotiationTimer !== null) {
                clearTimeout(negotiationTimer)
                negotiationTimer = null
              }
            }

            const failStripe = (err: Error) => {
              if (settled) return
              settled = true
              clearNegotiationTimer()
              activeChildPeers.delete(childId)
              try {
                filesDc.close()
              } catch {
                /* ignore */
              }
              try {
                childPc.close()
              } catch {
                /* ignore */
              }
              if (offerSent && !fileChildRevoked.value) {
                ws.sendRaw({
                  t: 'rc:file.child.complete',
                  session_id: sid,
                  child_id: childId,
                  transfer_id: id,
                })
              }
              rejectStripe(err)
            }

            activeChildPeers.set(childId, {
              transferId: id,
              pc: childPc,
              dc: filesDc,
              remoteDescriptionSet: false,
              pendingIce: [],
              reject: failStripe,
            })

            childPc.onicecandidate = (ev) => {
              if (!ev.candidate || settled) return
              const candidate = ev.candidate.toJSON()
              if (!offerSent) {
                pendingLocalIce.push(candidate)
                return
              }
              ws.sendRaw({
                t: 'rc:file.ice',
                session_id: sid,
                child_id: childId,
                transfer_id: id,
                candidate,
              })
            }

            const pumpStripe = async () => {
              if (pumping || settled || eofSent) return
              pumping = true
              try {
                while (!settled && !eofSent && stripeSent < length && stripeSent < allowedBytes) {
                  if (filesDc.readyState !== 'open') {
                    throw new Error('child upload channel closed during send')
                  }
                  if ((filesDc.bufferedAmount ?? 0) > UPLOAD_STRIPE_BUFFERED_HIGH_BYTES) {
                    await new Promise<void>((r) => {
                      let done = false
                      const finish = () => {
                        if (done) return
                        done = true
                        clearTimeout(t)
                        filesDc.removeEventListener?.('bufferedamountlow', finish)
                        r()
                      }
                      const t = setTimeout(finish, 10)
                      filesDc.addEventListener?.('bufferedamountlow', finish)
                    })
                    if (settled || eofSent) break
                    if ((filesDc.bufferedAmount ?? 0) > UPLOAD_STRIPE_BUFFERED_HIGH_BYTES) continue
                  }
                  const remainingInCredit = allowedBytes - stripeSent
                  const remainingInStripe = length - stripeSent
                  const step = Math.min(chunkBytes, remainingInCredit, remainingInStripe)
                  if (step <= 0) break
                  const waitMs = pacer.tryConsume(step, performance.now())
                  if (waitMs > 0) {
                    await new Promise<void>((r) => setTimeout(r, waitMs))
                    if (settled || eofSent) break
                    continue
                  }
                  const sliceBounds = computeSafeChunkSlice(totalSize, offset + stripeSent, step)
                  const chunkBuf = await file
                    .slice(sliceBounds.start, sliceBounds.end)
                    .arrayBuffer()
                  if (settled) return
                  filesDc.send(chunkBuf)
                  stripeSent += chunkBuf.byteLength
                  attemptSent = stripeSent
                  totalSent += chunkBuf.byteLength
                  const regEntry = filesRegistry.get(id)
                  if (regEntry && regEntry.kind === 'upload') {
                    regEntry.bytesAcked = Math.min(totalSize, totalSent)
                  }
                  patchTransfer(id, { status: 'running', bytes: Math.min(totalSize, totalSent) })
                  if (stripeSent - lastCheckpointBytes >= 1024 * 1024 || stripeSent === length) {
                    lastCheckpointBytes = stripeSent
                    void rcCheckpoints.save({
                      transferId: id,
                      direction: 'upload',
                      agentId,
                      path: destPath ?? '',
                      name: file.name,
                      totalSize,
                      sha256,
                      bytesCompleted: Math.min(totalSize, totalSent),
                      stripeOffsets: { [idx]: stripeSent },
                      updatedAtMs: Date.now(),
                    })
                  }
                }
                if (!settled && !eofSent && stripeSent === length) {
                  eofSent = true
                  eofSentStripes.add(idx)
                  filesDc.send(
                    JSON.stringify({
                      t: 'files:upload.eof',
                      id,
                      stripe_id: stripeId,
                      bytes: stripeSent,
                    }),
                  )
                }
              } catch (e) {
                failStripe(e instanceof Error ? e : new Error(String(e)))
              } finally {
                pumping = false
                if (!settled && !eofSent && stripeSent < length && stripeSent < allowedBytes) {
                  void pumpStripe()
                }
              }
            }

            filesDc.onopen = () => {
              if (settled) return
              clearNegotiationTimer()
              try {
                const beginMsg: Record<string, unknown> = {
                  t: 'files:upload.begin',
                  id,
                  stripe_id: stripeId,
                  stripe_index: idx,
                  stripe_count: actualChildren,
                  offset,
                  length,
                  name: file.name,
                  size: totalSize,
                  sha256,
                }
                if (relPath) beginMsg.rel_path = relPath
                if (destPath) beginMsg.dest_path = destPath
                filesDc.send(JSON.stringify(beginMsg))
              } catch (e) {
                failStripe(e instanceof Error ? e : new Error(String(e)))
              }
            }

            filesDc.onmessage = (ev) => {
              if (settled || typeof ev.data !== 'string') return
              let msg: {
                t?: string
                id?: string
                stripe_id?: string
                acked_bytes?: number
                credit_bytes?: number
                chunk_bytes?: number
                window_halvings?: number
                bytes?: number
                path?: string
                sha256?: string
                message?: string
              }
              try {
                msg = JSON.parse(ev.data)
              } catch {
                return
              }
              if (msg.t === 'files:error') {
                failStripe(new Error(String(msg.message ?? 'child upload error')))
              } else if (msg.t === 'files:upload.credit') {
                // Only reject fresh credit as a lost server receipt on a RETRY
                // attempt (`stripeAttempt > 0 && stripeSent === 0`) after EVERY
                // stripe already sent EOF. On a healthy original attempt where
                // `eofSent` just fired locally, an in-flight replenishment from
                // an earlier chunk is normal and simply ignored.
                if (eofSent) {
                  return
                }
                if (
                  stripeAttempt > 0 &&
                  stripeSent === 0 &&
                  eofSentStripes.has(idx) &&
                  eofSentStripes.size >= actualChildren
                ) {
                  failStripe(
                    new Error(
                      'upload completion ambiguous after EOF (server lost receipt); refusing duplicate upload',
                    ),
                  )
                  return
                }
                const acked = typeof msg.acked_bytes === 'number' ? msg.acked_bytes : 0
                const credit = typeof msg.credit_bytes === 'number' ? msg.credit_bytes : 0
                const halvings =
                  typeof msg.window_halvings === 'number' ? msg.window_halvings : 0
                if (typeof msg.chunk_bytes === 'number' && msg.chunk_bytes > 0) {
                  chunkBytes = msg.chunk_bytes
                }
                // Honor receiver-verified resumed stripe offset across X14 WebRTC reconnects
                // so already-written bytes are never re-sent!
                if (acked > stripeSent && acked <= length) {
                  const skipped = acked - stripeSent
                  stripeSent = acked
                  attemptSent = Math.max(attemptSent, stripeSent)
                  totalSent += skipped
                  patchTransfer(id, { status: 'running', bytes: Math.min(totalSize, totalSent) })
                }
                pacer.onCreditReplenish(
                  halvings,
                  filesDc.bufferedAmount ?? 0,
                  UPLOAD_STRIPE_BUFFERED_HIGH_BYTES,
                )
                const nextAllowed = Math.min(length, acked + credit)
                if (nextAllowed > allowedBytes) {
                  allowedBytes = nextAllowed
                }
                void pumpStripe()
              } else if (msg.t === 'files:upload.stripe_done') {
                if (stripeSent !== length) {
                  failStripe(
                    new Error(`child upload stripe ${idx} incomplete (${stripeSent}/${length})`),
                  )
                  return
                }
                settled = true
                clearNegotiationTimer()
                resolveStripe({ childId, filesDc, childPc })
              } else if (msg.t === 'files:upload.complete') {
                const parsedUploadSha = parseStrictSha256Hex(msg.sha256)
                const isIdempotentReceiptReplay =
                  stripeSent === 0 &&
                  eofSentStripes.has(idx) &&
                  parsedUploadSha.valid &&
                  parsedUploadSha.value === sha256.toLowerCase() &&
                  typeof msg.bytes === 'number' &&
                  msg.bytes === totalSize
                if (stripeSent !== length && !isIdempotentReceiptReplay) {
                  failStripe(
                    new Error(`child upload stripe ${idx} incomplete (${stripeSent}/${length})`),
                  )
                  return
                }
                if (
                  !parsedUploadSha.valid ||
                  (parsedUploadSha.value && parsedUploadSha.value !== sha256.toLowerCase())
                ) {
                  failStripe(
                    new Error(
                      !parsedUploadSha.valid
                        ? 'upload sha256 malformed in complete ack'
                        : 'upload sha256 mismatch in complete ack',
                    ),
                  )
                  return
                }
                completedResult = {
                  path: typeof msg.path === 'string' && msg.path ? msg.path : file.name,
                  bytes: typeof msg.bytes === 'number' ? msg.bytes : totalSize,
                  sha256: parsedUploadSha.value ?? sha256,
                }
                settled = true
                clearNegotiationTimer()
                resolveStripe({ childId, filesDc, childPc })
              }
            }

            filesDc.onclose = () => {
              if (!settled) {
                failStripe(new Error(`child upload channel closed early (${stripeSent}/${length})`))
              }
            }

            void (async () => {
              try {
                const offer = await childPc.createOffer()
                await childPc.setLocalDescription(offer)
                const offerSdp = childPc.localDescription?.sdp ?? offer.sdp ?? ''
                const proof = await signFileChildOfferProof({
                  pair: keyMat.pair,
                  publicKeyB64: keyMat.publicKeyB64,
                  sessionId: sid,
                  childId,
                  transferId: id,
                  direction: 'upload',
                  agentId,
                  controllerUserId: userId,
                  offerSdp,
                })
                if (!proof) {
                  throw new Error('failed to sign child upload SDP offer proof')
                }
                ws.sendRaw({
                  t: 'rc:file.sdp.offer',
                  session_id: sid,
                  child_id: childId,
                  transfer_id: id,
                  direction: 'upload',
                  sdp: offerSdp,
                  proof,
                })
                offerSent = true
                for (const candidate of pendingLocalIce.splice(0)) {
                  if (settled) break
                  ws.sendRaw({
                    t: 'rc:file.ice',
                    session_id: sid,
                    child_id: childId,
                    transfer_id: id,
                    candidate,
                  })
                }
              } catch (e) {
                failStripe(e instanceof Error ? e : new Error(String(e)))
              }
            })()
          })
        } catch (err) {
          // Rewind uncommitted bytes from this failed stripe attempt.
          totalSent = Math.max(0, totalSent - attemptSent)
          patchTransfer(id, { status: 'running', bytes: totalSent })
          throw err
        }
      }

      const uploadStripePromises = Array.from({ length: actualChildren }, async (_, idx) => {
        const offset = totalSize === 0 ? 0 : idx * base + Math.min(idx, rem)
        const length = totalSize === 0 ? 0 : base + (idx < rem ? 1 : 0)
        let lastErr: Error = new Error('child upload failed')
        for (let stripeAttempt = 0; stripeAttempt < MAX_STRIPE_ATTEMPTS; stripeAttempt += 1) {
          if (attemptAborted || cancelledByOperator || fileChildRevoked.value || disconnectGeneration !== originGen) {
            throw lastErr
          }
          try {
            return await runOneUploadStripeAttempt(idx, offset, length, stripeAttempt)
          } catch (e) {
            lastErr = e instanceof Error ? e : new Error(String(e))
            if (
              attemptAborted ||
              cancelledByOperator ||
              fileChildRevoked.value ||
              disconnectGeneration !== originGen ||
              isTerminalFileTransferError(lastErr.message) ||
              stripeAttempt + 1 >= MAX_STRIPE_ATTEMPTS
            ) {
              throw lastErr
            }
            const delay = STRIPE_RETRY_BACKOFF_MS[stripeAttempt] ?? 1500
            await sleepAbortable(delay, transferAbort.signal)
            if (attemptAborted || cancelledByOperator || fileChildRevoked.value || disconnectGeneration !== originGen) {
              throw lastErr
            }
            if (phase.value !== 'connected') {
              const ok = await waitForConnected(15_000, originGen)
              if (!ok || attemptAborted) throw lastErr
            }
          }
        }
        throw lastErr
      })
      stripePromises = uploadStripePromises

      const childHandles = await Promise.race([Promise.all(uploadStripePromises), cancelPromise])
      for (const h of childHandles) {
        activeChildPeers.delete(h.childId)
        try {
          h.filesDc.close()
        } catch {
          /* ignore */
        }
        try {
          h.childPc.close()
        } catch {
          /* ignore */
        }
        ws.sendRaw({
          t: 'rc:file.child.complete',
          session_id: sid,
          child_id: h.childId,
          transfer_id: id,
        })
      }
      if (!completedResult) {
        throw new Error('upload completed stripes without files:upload.complete')
      }
      settleEntry(id)
      const done: { path: string; bytes: number; sha256: string } = completedResult
      patchTransfer(id, { status: 'complete', bytes: done.bytes })
      return { path: done.path, bytes: done.bytes }
    } catch (e) {
      attemptAborted = true
      transferAbort.abort()
      const errMsg = e instanceof Error ? e.message : String(e)
      closeTransferFileChildren(id, errMsg)
      if (stripePromises.length > 0) {
        await Promise.allSettled(stripePromises)
      }
      // Automatic fallback to single-DC resumable upload ONLY when we have NOT
      // already sent EOF for every stripe (once all stripes sent EOF, the host
      // may already have committed; falling back would duplicate the file).
      const allStripesSentEof = eofSentStripes.size > 0 && eofSentStripes.size >= Math.min(childCount, Math.max(1, file.size))
      const shouldFallback =
        !allStripesSentEof &&
        !cancelledByOperator &&
        !fileChildRevoked.value &&
        disconnectGeneration === originGen &&
        !isTerminalFileTransferError(errMsg) &&
        channels.files?.readyState === 'open'
      if (shouldFallback) {
        filesRegistry.delete(id)
        try {
          channels.files?.send(JSON.stringify({ t: 'files:cancel', id }))
        } catch {
          /* best effort */
        }
        return uploadOne(file, relPath, destPath, {
          childConnections: 0,
          reuseRowId: id,
        })
      }
      settleEntry(id)
      patchTransfer(id, { status: 'error', error: errMsg })
      throw e instanceof Error ? e : new Error(errMsg)
    }
  }

  function downloadFileSingle(args: {
    id: string
    path: string
    fallbackName: string
    writable: SaveWritable | null
    saveMode: DownloadEntry['saveMode']
    reuseRow?: boolean
    copySize?: number
  }): Promise<{ name: string; bytes: number }> {
    const { id: rowId, path, fallbackName, writable, saveMode, reuseRow } = args
    let wireId = rowId
    const originGen = disconnectGeneration
    const originAgentId = lastConnectArgs?.agentId ?? agent?.value?.id ?? null

    return new Promise<{ name: string; bytes: number }>((resolve, reject) => {
      let wakeEvent: ((kind: 'dc-closed' | 'etag-mismatch', msg?: string) => void) | null = null
      const entry: DownloadEntry = {
        kind: 'download',
        status: 'pending',
        resolve,
        reject,
        saveMode,
        copySize: args.copySize,
        writable,
        blobs: [],
        name: fallbackName,
        suggestedName: fallbackName,
        bytesReceived: 0,
        expectedSize: null,
        segmentStartOffset: 0,
        segmentBytes: 0,
        segmentHasher: new StreamingSha256(),
        writeChain: Promise.resolve(),
        writeError: null,
        transferRowId: rowId,
        onDcClosed: () => {
          const w = wakeEvent
          wakeEvent = null
          w?.('dc-closed')
        },
        onEtagMismatch: (msg: string) => {
          const w = wakeEvent
          wakeEvent = null
          w?.('etag-mismatch', msg)
        },
      }
      filesRegistry.set(wireId, entry)
      if (!reuseRow) {
        pushTransfer({
          id: rowId,
          kind: 'download',
          name: fallbackName,
          bytes: 0,
          total: null,
          status: 'queued',
        })
      } else {
        patchTransfer(rowId, { status: 'running', bytes: 0, error: undefined })
      }

      const failDownload = (err: Error) => {
        const settled = settleEntry(wireId)
        if (settled?.kind === 'download') {
          if (wireId === activeDownloadId) activeDownloadId = null
          patchTransfer(rowId, { status: 'error', error: err.message })
          if (settled.writable) {
            void settled.writeChain
              .catch(() => {})
              .then(() => settled.writable?.abort(err.message).catch(() => {}))
          }
          settled.reject(err)
        }
      }

      const resetSinkToZero = async (): Promise<void> => {
        await entry.writeChain.catch(() => {})
        if (entry.saveMode === 'stream' && entry.writable) {
          if (
            typeof entry.writable.truncate !== 'function' ||
            typeof entry.writable.seek !== 'function'
          ) {
            throw new Error('stream sink does not support truncate/seek for clean restart')
          }
          await entry.writable.truncate(0)
          await entry.writable.seek(0)
        }
        entry.bytesReceived = 0
        entry.requestedOffset = 0
        entry.segmentStartOffset = 0
        entry.segmentBytes = 0
        entry.segmentHasher.reset()
        entry.etag = undefined
        entry.blobs = []
        entry.writeError = null
      }

      const rebindWireId = () => {
        if ((entry.status as string) === 'settled') return
        filesRegistry.delete(wireId)
        wireId = `${rowId}-r${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`
        filesRegistry.set(wireId, entry)
      }

      const isDownloadSettled = () => (entry.status as string) === 'settled'
      const isSameSession = () => {
        if (disconnectGeneration !== originGen) return false
        const curAgent = lastConnectArgs?.agentId ?? agent?.value?.id ?? null
        if (originAgentId && curAgent && curAgent !== originAgentId) return false
        return true
      }

      const runResumableDownload = async (): Promise<void> => {
        let attempt = 0
        let alreadyActiveRetries = 0
        while (!isDownloadSettled()) {
          if (!isSameSession()) {
            failDownload(new Error('disconnected or switched remote session'))
            return
          }
          const ch = channels.files
          if (!ch || ch.readyState !== 'open') {
            if (!supportsResume.value) {
              failDownload(new Error('files channel closed'))
              return
            }
          } else {
            await entry.writeChain.catch(() => {})
            if (isDownloadSettled() || (entry.status as string) === 'finalizing') return
            if (entry.writeError) {
              failDownload(entry.writeError)
              return
            }
            entry.status = 'pending'
            const wantResume =
              attempt > 0 &&
              entry.bytesReceived > 0 &&
              entry.expectedSize !== null &&
              entry.bytesReceived < entry.expectedSize &&
              Boolean(entry.etag)
            const req: Record<string, unknown> = { t: 'files:get', id: wireId, path }
            if (wantResume) {
              entry.requestedOffset = entry.bytesReceived
              req.offset = entry.bytesReceived
              req.if_etag = entry.etag
            } else if (attempt > 0 && entry.bytesReceived > 0) {
              await resetSinkToZero()
            } else {
              entry.requestedOffset = 0
            }
            if (channels.files !== ch || ch.readyState !== 'open') {
              if (!supportsResume.value) {
                failDownload(new Error('files channel closed'))
                return
              }
            } else {
              entry.channel = ch
              // Arm event waiter BEFORE ch.send() so synchronous or fast microtask
              // replies (e.g. immediate files:error etag mismatch or DC drop) can
              // never fire before wakeEvent is registered.
              const evPromise = new Promise<{ kind: 'settled' | 'dc-closed' | 'etag-mismatch'; msg?: string }>(
                (res) => {
                  if (isDownloadSettled() || (entry.status as string) === 'finalizing') {
                    res({ kind: 'settled' })
                    return
                  }
                  wakeEvent = (kind, msg) => {
                    if (isDownloadSettled() || (entry.status as string) === 'finalizing') res({ kind: 'settled' })
                    else res({ kind, msg })
                  }
                },
              )
              let sendFailed = false
              try {
                ch.send(JSON.stringify(req))
              } catch (e) {
                sendFailed = true
                wakeEvent = null
                if (!supportsResume.value) {
                  failDownload(e instanceof Error ? e : new Error(String(e)))
                  return
                }
              }
              if (!sendFailed) {
                const ev = await evPromise
                if (ev.kind === 'settled' || isDownloadSettled() || (entry.status as string) === 'finalizing') return
                if (ev.kind === 'etag-mismatch') {
                  if (/another outgoing transfer is already active/i.test(ev.msg ?? '')) {
                    alreadyActiveRetries += 1
                    if (alreadyActiveRetries > 20) {
                      failDownload(new Error(ev.msg ?? 'another outgoing transfer is already active'))
                      return
                    }
                    // Previous cancelled pump is releasing its outgoing slot on the
                    // agent — wait briefly and retry without losing progress.
                    await new Promise((r) => setTimeout(r, 100))
                    if (isDownloadSettled() || (entry.status as string) === 'finalizing') return
                    rebindWireId()
                    attempt += 1
                    continue
                  }
                  alreadyActiveRetries = 0
                  // Remote file changed on disk mid-download — cleanly restart from byte 0.
                  await resetSinkToZero()
                  rebindWireId()
                  attempt += 1
                  continue
                }
                if (!supportsResume.value) {
                  failDownload(new Error('files channel closed'))
                  return
                }
              }
            }
          }

          if (!isSameSession()) {
            failDownload(new Error('disconnected or switched remote session'))
            return
          }
          patchTransfer(rowId, {
            status: 'reconnecting',
            error: `attempt ${attempt + 1}`,
          })
          const backoffMs =
            attempt < RC_RECONNECT_LADDER_MS.length
              ? RC_RECONNECT_LADDER_MS[attempt]
              : RC_RECONNECT_STEADY_MS
          await new Promise((r) => setTimeout(r, backoffMs))
          if (isDownloadSettled() || (entry.status as string) === 'finalizing') return
          if (!isSameSession()) {
            failDownload(new Error('disconnected or switched remote session'))
            return
          }
          const connected = await waitForConnected(Number.POSITIVE_INFINITY, originGen)
          if (!connected || !isSameSession()) {
            failDownload(new Error('files channel closed'))
            return
          }
          if (isDownloadSettled() || (entry.status as string) === 'finalizing') return
          const fileChanOpen = await waitForFilesChannel(
            Number.POSITIVE_INFINITY,
            250,
            originGen,
          )
          if (!fileChanOpen || !isSameSession()) {
            failDownload(new Error('file channel did not re-open (operator disconnect?)'))
            return
          }
          rebindWireId()
          attempt += 1
        }
      }

      void runResumableDownload().catch((err: unknown) => {
        failDownload(err instanceof Error ? err : new Error(String(err)))
      })
    })
  }

  async function downloadFileWithChildren(args: {
    id: string
    path: string
    fallbackName: string
    writable: SaveWritable | null
    saveMode: 'stream' | 'blob'
    childCount: number
    sizeHint?: number
    sid: string
    agentId: string
    userId: string
  }): Promise<{ name: string; bytes: number }> {
    const { id, path, fallbackName, writable, saveMode, childCount, sizeHint, sid, agentId, userId } =
      args
    const MAX_STRIPE_ATTEMPTS = 3
    const STRIPE_RETRY_BACKOFF_MS = [500, 1500]
    const CHILD_NEGOTIATION_TIMEOUT_MS = 30_000
    const X14_DOWNLOAD_MAX_MEM_BYTES = 128 * 1024 * 1024
    const originGen = disconnectGeneration
    let attemptAborted = false
    const transferAbort = new AbortController()
    let stripePromises: Array<Promise<ArrayBuffer[]>> = []
    pushTransfer({
      id,
      kind: 'download',
      name: fallbackName,
      bytes: 0,
      total: sizeHint ?? null,
      status: 'queued',
    })
    let cancelledByOperator = false
    let outerReject: ((err: Error) => void) | null = null
    const cancelPromise = new Promise<never>((_, reject) => {
      outerReject = reject
    })
    filesRegistry.set(id, {
      kind: 'download',
      status: 'pending',
      resolve: () => {},
      reject: (err: Error) => {
        if (/cancelled|canceled/i.test(err.message)) {
          cancelledByOperator = true
        }
        outerReject?.(err)
      },
      saveMode,
      writable,
      blobs: [],
      name: fallbackName,
      suggestedName: fallbackName,
      bytesReceived: 0,
      expectedSize: sizeHint ?? null,
      segmentStartOffset: 0,
      segmentBytes: 0,
      segmentHasher: new StreamingSha256(),
      writeChain: Promise.resolve(),
      writeError: null,
      transferRowId: id,
      skipFinalize: true,
    })

    const originAgentId = lastConnectArgs?.agentId ?? null
    const requireWritableRewind = async (w: SaveWritable, pos: number) => {
      if (typeof w.truncate !== 'function' || typeof w.seek !== 'function') {
        throw new Error('save sink does not support truncate/seek rewind')
      }
      await w.truncate(pos)
      await w.seek(pos)
    }

    let resolvedName = fallbackName
    let resolvedMime: string | undefined
    let resolvedEtag: string | undefined
    let totalSize: number | null = null
    try {
      // Always probe authoritative size + etag on the primary files channel so
      // a stale directory-listing sizeHint can never mis-slice stripes or miss
      // mid-download file mutations across stripes.
      const probed = await probeFileMetadata(`${id}-probe`, path)
      resolvedName = probed.name || fallbackName
      resolvedMime = probed.mime
      resolvedEtag = probed.etag
      totalSize = probed.size
      if (totalSize === null || totalSize < 0) {
        throw new Error('unable to determine file size for striped download')
      }
      if (saveMode === 'blob' && totalSize > DOWNLOAD_BLOB_HARD_CAP) {
        throw new Error(
          `download exceeds ${Math.round(DOWNLOAD_BLOB_HARD_CAP / (1024 * 1024 * 1024))} GiB browser-memory cap`,
        )
      }
      // Striped download requires an authoritative version ETag so concurrent
      // stripes can never splice bytes from two versions of a mutated file;
      // fall back cleanly to single-DC full GET when the peer omits ETag.
      if (!resolvedEtag) {
        if (
          cancelledByOperator ||
          disconnectGeneration !== originGen ||
          (lastConnectArgs?.agentId ?? null) !== originAgentId
        ) {
          throw new Error('session changed before download fallback')
        }
        filesRegistry.delete(id)
        return downloadFileSingle({
          id,
          path,
          fallbackName: resolvedName,
          writable,
          saveMode,
          reuseRow: true,
        })
      }
      // For streaming saves > 128 MiB with an authoritative ETag, download
      // sequentially in bounded 16 MiB range windows on the primary files DC,
      // draining `writable.write(...)` to disk BEFORE requesting the next
      // window so memory stays strictly O(1) <= 16 MiB even against a slow disk.
      if (saveMode === 'stream' && writable && totalSize > X14_DOWNLOAD_MAX_MEM_BYTES) {
        const WINDOW_BYTES = 16 * 1024 * 1024
        const WINDOW_RETRY_MAX = 6
        const WINDOW_RETRY_BACKOFF = [500, 1000, 2000, 4000, 5000, 5000]
        patchTransfer(id, { status: 'running', name: resolvedName, total: totalSize })
        let cursor = 0
        let winIdx = 0
        let activeEtag = resolvedEtag
        let activeTotal = totalSize
        let restartedForMutation = false
        while (cursor < activeTotal) {
          if (cancelledByOperator || disconnectGeneration !== originGen) {
            throw new Error(cancelledByOperator ? 'cancelled by operator' : 'disconnected')
          }
          const winLen = Math.min(WINDOW_BYTES, activeTotal - cursor)
          const wireId = `${id}-w${winIdx}`
          let attempt = 0
          while (true) {
            if (cancelledByOperator || disconnectGeneration !== originGen) {
              throw new Error(cancelledByOperator ? 'cancelled by operator' : 'disconnected')
            }
            const fch = channels.files
            if (!fch || fch.readyState !== 'open') {
              patchTransfer(id, { status: 'reconnecting', bytes: cursor })
              const ok = await waitForFilesChannel(30_000, 100, originGen)
              if (!ok || cancelledByOperator || disconnectGeneration !== originGen) {
                throw new Error('files channel disconnected during windowed download')
              }
              continue
            }
            const winWireId = attempt === 0 ? wireId : `${wireId}-r${attempt}`
            let winEntryRef: DownloadEntry | null = null
            try {
              await new Promise<void>((resolveWin, rejectWin) => {
                let winSettled = false
                const finish = (err?: Error) => {
                  if (winSettled) return
                  winSettled = true
                  filesRegistry.delete(winWireId)
                  if (activeDownloadId === winWireId) activeDownloadId = null
                  if (err) rejectWin(err)
                  else resolveWin()
                }
                const winEntry: DownloadEntry = {
                  kind: 'download',
                  status: 'pending',
                  resolve: () => finish(),
                  reject: (e: Error) => finish(e),
                  saveMode: 'stream',
                  writable,
                  blobs: [],
                  name: resolvedName,
                  suggestedName: fallbackName,
                  bytesReceived: cursor,
                  expectedSize: activeTotal,
                  requestedOffset: cursor,
                  requestedLength: winLen,
                  etag: activeEtag,
                  mime: resolvedMime,
                  segmentStartOffset: cursor,
                  segmentBytes: 0,
                  segmentHasher: new StreamingSha256(),
                  writeChain: Promise.resolve(),
                  writeError: null,
                  pendingWriteBytes: 0,
                  transferRowId: id,
                  channel: fch,
                  skipFinalize: true,
                  onEtagMismatch: () => finish(new Error('etag mismatch')),
                  onDcClosed: () => finish(new Error('files channel closed during window')),
                }
                winEntryRef = winEntry
                filesRegistry.set(winWireId, winEntry)
                // Do NOT bind `activeDownloadId` before `files:offer` arrives
                // so any stray binary frames from an older transfer cannot land here.
                try {
                  if (channels.files !== fch || fch.readyState !== 'open') {
                    throw new Error('files channel closed before window send')
                  }
                  fch.send(
                    JSON.stringify({
                      t: 'files:get',
                      id: winWireId,
                      path,
                      offset: cursor,
                      length: winLen,
                      if_etag: activeEtag,
                    }),
                  )
                } catch (sendErr) {
                  finish(sendErr instanceof Error ? sendErr : new Error(String(sendErr)))
                }
              })
              // Window bytes verified via SHA-256 and fully drained to disk!
              cursor += winLen
              winIdx += 1
              patchTransfer(id, { status: 'running', bytes: cursor, total: activeTotal })
              break
            } catch (winErr) {
              // ALWAYS drain any in-flight writable.write() promises from the
              // failed window BEFORE rewinding/truncating or falling back!
              if (winEntryRef) {
                await (winEntryRef as DownloadEntry).writeChain.catch(() => {})
              }
              const wmsg = winErr instanceof Error ? winErr.message : String(winErr)
              if (/etag mismatch/i.test(wmsg) && !restartedForMutation) {
                restartedForMutation = true
                await requireWritableRewind(writable, 0)
                if (
                  cancelledByOperator ||
                  disconnectGeneration !== originGen ||
                  (lastConnectArgs?.agentId ?? null) !== originAgentId ||
                  channels.files?.readyState !== 'open'
                ) {
                  throw new Error('session changed before download retry')
                }
                const reprobed = await probeFileMetadata(`${id}-reprobe`, path)
                if (!reprobed.etag || reprobed.size === null) {
                  if (
                    cancelledByOperator ||
                    disconnectGeneration !== originGen ||
                    (lastConnectArgs?.agentId ?? null) !== originAgentId
                  ) {
                    throw new Error('session changed before download fallback')
                  }
                  filesRegistry.delete(id)
                  return downloadFileSingle({
                    id,
                    path,
                    fallbackName: resolvedName,
                    writable,
                    saveMode,
                    reuseRow: true,
                  })
                }
                activeEtag = reprobed.etag
                activeTotal = reprobed.size
                cursor = 0
                winIdx = 0
                break
              }
              if (
                cancelledByOperator ||
                disconnectGeneration !== originGen ||
                isTerminalFileTransferError(wmsg) ||
                attempt >= WINDOW_RETRY_MAX
              ) {
                throw winErr
              }
              await requireWritableRewind(writable, cursor)
              attempt += 1
              patchTransfer(id, { status: 'reconnecting', bytes: cursor })
              await sleepAbortable(
                WINDOW_RETRY_BACKOFF[attempt - 1] ?? 2000,
                transferAbort.signal,
              )
            }
          }
        }
        await writable.close()
        settleEntry(id)
        patchTransfer(id, { status: 'complete', bytes: activeTotal })
        return { name: resolvedName, bytes: activeTotal }
      }
      const entry: DownloadEntry = {
        kind: 'download',
        status: 'pending',
        resolve: () => {},
        reject: () => {},
        saveMode,
        writable,
        blobs: [],
        name: resolvedName,
        suggestedName: fallbackName,
        bytesReceived: 0,
        expectedSize: totalSize,
        mime: resolvedMime,
        etag: resolvedEtag,
        segmentStartOffset: 0,
        segmentBytes: 0,
        segmentHasher: new StreamingSha256(),
        writeChain: Promise.resolve(),
        writeError: null,
        transferRowId: id,
      }
      patchTransfer(id, {
        status: 'running',
        name: resolvedName,
        total: totalSize,
      })
      if (totalSize === 0) {
        await finalizeDownload(entry, 0)
        settleEntry(id)
        patchTransfer(id, { status: 'complete', bytes: 0 })
        return { name: resolvedName, bytes: 0 }
      }
      const keyMat = await ensureFileChildRegistered()
      const actualChildren = Math.min(childCount, totalSize)
      const base = Math.floor(totalSize / actualChildren)
      const rem = totalSize % actualChildren
      let totalReceived = 0

      const runOneDownloadStripeAttempt = async (
        idx: number,
        offset: number,
        length: number,
        stripeAttempt: number,
      ): Promise<ArrayBuffer[]> => {
        if (attemptAborted || cancelledByOperator || fileChildRevoked.value || disconnectGeneration !== originGen) {
          throw new Error(cancelledByOperator ? 'cancelled by operator' : 'child download aborted')
        }
        const childId = await reserveFileChild(sid, id)
        if (attemptAborted || cancelledByOperator || fileChildRevoked.value || disconnectGeneration !== originGen) {
          throw new Error(cancelledByOperator ? 'cancelled by operator' : 'child download aborted')
        }
        await prepareFileChild(childId, id)
        if (fileChildRevoked.value) {
          throw new Error('file child capability revoked')
        }
        if (attemptAborted || cancelledByOperator || disconnectGeneration !== originGen) {
          throw new Error(cancelledByOperator ? 'cancelled by operator' : 'child download aborted')
        }
        const childPc = new RTCPeerConnection({
          iceServers: lastIceServers as RTCIceServer[],
          bundlePolicy: 'max-bundle',
        })
        const filesDc = childPc.createDataChannel('files', { ordered: true })
        filesDc.binaryType = 'arraybuffer'

        let attemptBytes = 0
        try {
          return await new Promise<ArrayBuffer[]>((resolveStripe, rejectStripe) => {
            let settled = false
            let offerValidated = false
            const chunks: ArrayBuffer[] = []
            const stripeHasher = new StreamingSha256()
            let stripeBytes = 0
            let pendingBlobBytes = 0
            let stripeBlobChain: Promise<void> = Promise.resolve()
            let hasPendingBlob = false
            const stripeTransferId =
              stripeAttempt === 0 ? `${id}-s${idx}` : `${id}-s${idx}-r${stripeAttempt}`

            let offerSent = false
            const pendingLocalIce: RTCIceCandidateInit[] = []
            let negotiationTimer: ReturnType<typeof setTimeout> | null = setTimeout(() => {
              failStripe(new Error(`child download stripe ${idx} negotiation timed out`))
            }, CHILD_NEGOTIATION_TIMEOUT_MS)
            const clearNegotiationTimer = () => {
              if (negotiationTimer !== null) {
                clearTimeout(negotiationTimer)
                negotiationTimer = null
              }
            }

            const failStripe = (err: Error) => {
              if (settled) return
              settled = true
              clearNegotiationTimer()
              activeChildPeers.delete(childId)
              try {
                filesDc.close()
              } catch {
                /* ignore */
              }
              try {
                childPc.close()
              } catch {
                /* ignore */
              }
              if (offerSent && !fileChildRevoked.value) {
                ws.sendRaw({
                  t: 'rc:file.child.complete',
                  session_id: sid,
                  child_id: childId,
                  transfer_id: id,
                })
              }
              rejectStripe(err)
            }

            activeChildPeers.set(childId, {
              transferId: id,
              pc: childPc,
              dc: filesDc,
              remoteDescriptionSet: false,
              pendingIce: [],
              reject: failStripe,
            })

            childPc.onicecandidate = (ev) => {
              if (!ev.candidate || settled) return
              const candidate = ev.candidate.toJSON()
              if (!offerSent) {
                pendingLocalIce.push(candidate)
                return
              }
              ws.sendRaw({
                t: 'rc:file.ice',
                session_id: sid,
                child_id: childId,
                transfer_id: id,
                candidate,
              })
            }

            filesDc.onopen = () => {
              if (settled) return
              clearNegotiationTimer()
              try {
                const req: Record<string, unknown> = {
                  t: 'files:get',
                  id: stripeTransferId,
                  path,
                  offset,
                  length,
                }
                if (resolvedEtag) {
                  req.if_etag = resolvedEtag
                }
                filesDc.send(JSON.stringify(req))
              } catch (e) {
                failStripe(e instanceof Error ? e : new Error(String(e)))
              }
            }

            filesDc.onmessage = (ev) => {
              if (settled) return
              if (typeof ev.data !== 'string') {
                if (!offerValidated) {
                  failStripe(new Error(`child stripe ${idx} received data before validated files:offer`))
                  return
                }
                const data = ev.data as ArrayBuffer | Blob
                const onBuf = (buf: ArrayBuffer) => {
                  if (settled) return
                  if (!offerValidated) {
                    failStripe(new Error(`child stripe ${idx} received data before validated files:offer`))
                    return
                  }
                  if (stripeBytes + buf.byteLength > length) {
                    failStripe(
                      new Error(
                        `child stripe ${idx} overflow (${stripeBytes + buf.byteLength}/${length} bytes)`,
                      ),
                    )
                    return
                  }
                  chunks.push(buf)
                  stripeHasher.update(buf)
                  stripeBytes += buf.byteLength
                  attemptBytes = stripeBytes
                  totalReceived += buf.byteLength
                  patchTransfer(id, {
                    status: 'running',
                    bytes: Math.min(totalSize ?? totalReceived, totalReceived),
                  })
                }
                if (data instanceof ArrayBuffer && !hasPendingBlob) {
                  onBuf(data)
                } else if (data instanceof ArrayBuffer) {
                  if (stripeBytes + pendingBlobBytes + data.byteLength > length) {
                    failStripe(
                      new Error(
                        `child stripe ${idx} overflow (${stripeBytes + pendingBlobBytes + data.byteLength}/${length} bytes)`,
                      ),
                    )
                    return
                  }
                  pendingBlobBytes += data.byteLength
                  stripeBlobChain = stripeBlobChain.then(() => {
                    pendingBlobBytes = Math.max(0, pendingBlobBytes - data.byteLength)
                    onBuf(data)
                  })
                } else if (data instanceof Blob) {
                  if (stripeBytes + pendingBlobBytes + data.size > length) {
                    failStripe(
                      new Error(
                        `child stripe ${idx} overflow (${stripeBytes + pendingBlobBytes + data.size}/${length} bytes)`,
                      ),
                    )
                    return
                  }
                  hasPendingBlob = true
                  const blobSize = data.size
                  pendingBlobBytes += blobSize
                  stripeBlobChain = stripeBlobChain.then(async () => {
                    try {
                      if (settled) return
                      const buf = await data.arrayBuffer()
                      onBuf(buf)
                    } finally {
                      pendingBlobBytes = Math.max(0, pendingBlobBytes - blobSize)
                    }
                  })
                }
                return
              }
              let msg: {
                t?: string
                id?: string
                size?: number
                offset?: number
                bytes?: number
                sha256?: string
                etag?: string
                message?: string
                name?: string
                mime?: string
              }
              try {
                msg = JSON.parse(ev.data)
              } catch {
                return
              }
              if (msg.t === 'files:offer') {
                // Require matching transfer id, version ETag, exact total file
                // size, and requested stripe offset on EVERY child stripe.
                if (msg.id !== undefined && msg.id !== stripeTransferId) {
                  failStripe(new Error(`child stripe ${idx} offer id mismatch`))
                  return
                }
                if (typeof msg.etag !== 'string' || msg.etag !== resolvedEtag) {
                  failStripe(new Error(`child stripe ${idx} etag mismatch`))
                  return
                }
                if (typeof msg.size !== 'number' || msg.size !== totalSize) {
                  failStripe(new Error(`child stripe ${idx} size mismatch (etag mismatch)`))
                  return
                }
                if (typeof msg.offset !== 'number' || msg.offset !== offset) {
                  failStripe(new Error(`child stripe ${idx} offset mismatch`))
                  return
                }
                offerValidated = true
                if (idx === 0) {
                  if (typeof msg.name === 'string' && msg.name) {
                    resolvedName = msg.name
                    entry.name = msg.name
                  }
                  if (typeof msg.mime === 'string' && msg.mime) {
                    entry.mime = msg.mime
                  }
                }
              } else if (msg.t === 'files:error') {
                failStripe(new Error(String(msg.message ?? 'child download error')))
              } else if (msg.t === 'files:eof') {
                if (!offerValidated) {
                  failStripe(new Error(`child stripe ${idx} received EOF before validated files:offer`))
                  return
                }
                const parsedSha = parseStrictSha256Hex(msg.sha256)
                void stripeBlobChain.then(() => {
                  if (settled) return
                  if (!offerValidated) {
                    failStripe(new Error(`child stripe ${idx} received EOF before validated files:offer`))
                    return
                  }
                  if (!parsedSha.valid) {
                    failStripe(
                      new Error(`child stripe ${idx} SHA-256 verification failed: malformed digest`),
                    )
                    return
                  }
                  if (stripeBytes !== length) {
                    failStripe(
                      new Error(`child stripe ${idx} truncated (${stripeBytes}/${length} bytes)`),
                    )
                    return
                  }
                  if (parsedSha.value) {
                    const actualSha = stripeHasher.digestHex()
                    if (actualSha !== parsedSha.value) {
                      failStripe(
                        new Error(
                          `child stripe ${idx} SHA-256 verification failed: expected ${parsedSha.value}, got ${actualSha}`,
                        ),
                      )
                      return
                    }
                  }
                  settled = true
                  clearNegotiationTimer()
                  activeChildPeers.delete(childId)
                  try {
                    filesDc.close()
                  } catch {
                    /* ignore */
                  }
                  try {
                    childPc.close()
                  } catch {
                    /* ignore */
                  }
                  ws.sendRaw({
                    t: 'rc:file.child.complete',
                    session_id: sid,
                    child_id: childId,
                    transfer_id: id,
                  })
                  resolveStripe(chunks)
                })
              }
            }

            filesDc.onclose = () => {
              if (!settled) {
                failStripe(new Error(`child files channel closed early (${stripeBytes}/${length})`))
              }
            }

            void (async () => {
              try {
                const offer = await childPc.createOffer()
                await childPc.setLocalDescription(offer)
                const offerSdp = childPc.localDescription?.sdp ?? offer.sdp ?? ''
                const proof = await signFileChildOfferProof({
                  pair: keyMat.pair,
                  publicKeyB64: keyMat.publicKeyB64,
                  sessionId: sid,
                  childId,
                  transferId: id,
                  agentId,
                  controllerUserId: userId,
                  offerSdp,
                })
                if (!proof) {
                  throw new Error('failed to sign child SDP offer proof')
                }
                ws.sendRaw({
                  t: 'rc:file.sdp.offer',
                  session_id: sid,
                  child_id: childId,
                  transfer_id: id,
                  direction: 'download',
                  sdp: offerSdp,
                  proof,
                })
                offerSent = true
                for (const candidate of pendingLocalIce.splice(0)) {
                  if (settled) break
                  ws.sendRaw({
                    t: 'rc:file.ice',
                    session_id: sid,
                    child_id: childId,
                    transfer_id: id,
                    candidate,
                  })
                }
              } catch (e) {
                failStripe(e instanceof Error ? e : new Error(String(e)))
              }
            })()
          })
        } catch (err) {
          totalReceived = Math.max(0, totalReceived - attemptBytes)
          patchTransfer(id, { status: 'running', bytes: totalReceived })
          throw err
        }
      }

      const downloadStripePromises = Array.from({ length: actualChildren }, async (_, idx) => {
        const offset = idx * base + Math.min(idx, rem)
        const length = base + (idx < rem ? 1 : 0)
        let lastErr: Error = new Error('child download failed')
        for (let stripeAttempt = 0; stripeAttempt < MAX_STRIPE_ATTEMPTS; stripeAttempt += 1) {
          if (attemptAborted || cancelledByOperator || fileChildRevoked.value || disconnectGeneration !== originGen) {
            throw lastErr
          }
          try {
            return await runOneDownloadStripeAttempt(idx, offset, length, stripeAttempt)
          } catch (e) {
            lastErr = e instanceof Error ? e : new Error(String(e))
            if (
              attemptAborted ||
              cancelledByOperator ||
              fileChildRevoked.value ||
              disconnectGeneration !== originGen ||
              /etag mismatch/i.test(lastErr.message) ||
              isTerminalFileTransferError(lastErr.message) ||
              stripeAttempt + 1 >= MAX_STRIPE_ATTEMPTS
            ) {
              throw lastErr
            }
            const delay = STRIPE_RETRY_BACKOFF_MS[stripeAttempt] ?? 1500
            await sleepAbortable(delay, transferAbort.signal)
            if (attemptAborted || cancelledByOperator || fileChildRevoked.value || disconnectGeneration !== originGen) {
              throw lastErr
            }
            if (phase.value !== 'connected') {
              const ok = await waitForConnected(15_000, originGen)
              if (!ok || attemptAborted) throw lastErr
            }
          }
        }
        throw lastErr
      })
      stripePromises = downloadStripePromises

      const orderedStripes = await Promise.race([Promise.all(downloadStripePromises), cancelPromise])
      for (const stripeChunks of orderedStripes) {
        for (const chunk of stripeChunks) {
          if (entry.saveMode === 'stream' && entry.writable) {
            await entry.writable.write(chunk)
          } else {
            entry.blobs.push(chunk)
          }
        }
      }
      entry.bytesReceived = totalSize
      await finalizeDownload(entry, totalSize)
      settleEntry(id)
      patchTransfer(id, { status: 'complete', bytes: totalSize })
      return { name: resolvedName, bytes: totalSize }
    } catch (e) {
      attemptAborted = true
      transferAbort.abort()
      const errMsg = e instanceof Error ? e.message : String(e)
      closeTransferFileChildren(id, errMsg)
      if (stripePromises.length > 0) {
        await Promise.allSettled(stripePromises)
      }
      // Automatic fallback to single-DC resumable download reusing the already-open
      // writable handle (no second save picker!) on non-terminal child failure
      // or mid-transfer file mutation (etag mismatch).
      const shouldFallback =
        !cancelledByOperator &&
        !fileChildRevoked.value &&
        disconnectGeneration === originGen &&
        (!isTerminalFileTransferError(errMsg) || /etag mismatch/i.test(errMsg)) &&
        channels.files?.readyState === 'open'
      if (shouldFallback) {
        // Keep `id` registered in `filesRegistry` UNTIL AFTER async disk rewind
        // completes so an operator `cancelDownload(id)` during `truncate`/`seek`
        // flips `cancelledByOperator` instead of being silently lost!
        if (writable) {
          try {
            await requireWritableRewind(writable, 0)
          } catch (rewindErr) {
            filesRegistry.delete(id)
            const rewindMsg = rewindErr instanceof Error ? rewindErr.message : String(rewindErr)
            patchTransfer(id, { status: 'error', error: rewindMsg })
            void writable.abort(rewindMsg).catch(() => {})
            throw rewindErr instanceof Error ? rewindErr : new Error(rewindMsg)
          }
        }
        // Re-verify operator cancellation & device/session identity AFTER the
        // async rewind awaits before unregistering and launching fallback!
        if (
          cancelledByOperator ||
          disconnectGeneration !== originGen ||
          (lastConnectArgs?.agentId ?? null) !== originAgentId ||
          channels.files?.readyState !== 'open'
        ) {
          filesRegistry.delete(id)
          const msg = cancelledByOperator
            ? 'cancelled by user'
            : 'session changed before download fallback'
          patchTransfer(id, {
            status: cancelledByOperator ? 'cancelled' : 'error',
            error: msg,
          })
          if (writable) {
            void writable.abort(msg).catch(() => {})
          }
          throw new Error(msg)
        }
        filesRegistry.delete(id)
        return downloadFileSingle({
          id,
          path,
          fallbackName: resolvedName,
          writable,
          saveMode,
          reuseRow: true,
        })
      }
      settleEntry(id)
      patchTransfer(id, { status: 'error', error: errMsg })
      if (writable) {
        void writable.abort(errMsg).catch(() => {})
      }
      throw e instanceof Error ? e : new Error(errMsg)
    }
  }

  /** Download a single file from the host to the browser's local
   *  filesystem. `path` is the absolute host path (subject to the
   *  agent's denylist). `suggestedName` overrides the filename in the
   *  save dialog / anchor download. Returns the agent-reported byte
   *  count on success.
   *
   *  Implementation strategy:
   *  - Chrome / Edge / Safari 17+: opens `showSaveFilePicker` BEFORE
   *    sending the request (browsers require a user-gesture chain),
   *    streams chunks directly into the chosen file.
   *  - Firefox / Safari < 17: accumulates chunks in an in-memory
   *    Blob and triggers an `<a download>` click on completion.
   *    Capped at 2 GiB to prevent OOM.
   */
  async function downloadFile(
    path: string,
    suggestedName?: string,
    options?: { childConnections?: number; sizeHint?: number },
  ): Promise<{ name: string; bytes: number }> {
    const ch = channels.files
    if (!ch || ch.readyState !== 'open') {
      throw new Error('files channel not open')
    }
    // Capture session identity BEFORE awaiting showSaveFilePicker so switching
    // devices while the native save dialog is open can never send this path to
    // a newly connected device.
    const prePickerGen = disconnectGeneration
    const prePickerSid = sessionId.value
    const prePickerAgentId = lastConnectArgs?.agentId ?? agent?.value?.id ?? null
    const id = `dl-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`
    const fallbackName = suggestedName ?? path.split(/[\\/]/).pop() ?? 'download.bin'

    // Try to open showSaveFilePicker FIRST (before any await past the
    // user gesture) — browsers require this. If unavailable, fall
    // back to the Blob path; if the user cancels the picker, throw.
    let writable: SaveWritable | null = null
    let saveMode: DownloadEntry['saveMode'] = 'pending'
    type ShowSaveFilePicker = (options?: {
      suggestedName?: string
      types?: { description?: string; accept: Record<string, string[]> }[]
    }) => Promise<{
      createWritable: () => Promise<SaveWritable>
    }>
    const showSavePicker = (window as unknown as { showSaveFilePicker?: ShowSaveFilePicker })
      .showSaveFilePicker
    if (typeof showSavePicker === 'function') {
      try {
        const handle = await showSavePicker({ suggestedName: fallbackName })
        writable = await handle.createWritable()
        saveMode = 'stream'
      } catch (e) {
        // User cancelled or picker errored — propagate as user-facing
        // error so the UI can show "Download cancelled".
        throw e instanceof Error ? e : new Error(String(e))
      }
    } else {
      // Fall back to disk-backed OPFS streaming sink when available (Firefox / Safari 17+)
      // so >2 GiB downloads stream safely with O(1) RAM before falling back to Blob!
      const opfsWritable = await tryOpenOpfsStreamingSink(id, fallbackName)
      if (opfsWritable) {
        writable = opfsWritable
        saveMode = 'stream'
      } else {
        saveMode = 'blob'
      }
    }

    const postPickerAgentId = lastConnectArgs?.agentId ?? agent?.value?.id ?? null
    if (
      disconnectGeneration !== prePickerGen ||
      sessionId.value !== prePickerSid ||
      postPickerAgentId !== prePickerAgentId ||
      !channels.files ||
      channels.files.readyState !== 'open'
    ) {
      if (writable) {
        await writable.abort('remote session changed while save picker was open').catch(() => {})
      }
      throw new Error('remote session changed or disconnected while save dialog was open')
    }

    const requestedChildren = clampDownloadChildConnections(
      options?.childConnections ??
        (concurrentDownloadChildren.value > 0
          ? concurrentDownloadChildren.value
          : readStoredChildConnections()),
    )
    const sid = sessionId.value
    const agentId = lastConnectArgs?.agentId ?? agent?.value?.id ?? null
    const userId = opts?.userId?.() ?? null
    if (
      requestedChildren >= 1 &&
      !externalMode &&
      !sharedMode &&
      !fileChildRevoked.value &&
      sid &&
      agentId &&
      userId &&
      channels.control?.readyState === 'open'
    ) {
      return downloadFileWithChildren({
        id,
        path,
        fallbackName,
        writable,
        saveMode: saveMode === 'stream' ? 'stream' : 'blob',
        childCount: requestedChildren,
        sizeHint: options?.sizeHint,
        sid,
        agentId,
        userId,
      })
    }

    return downloadFileSingle({
      id,
      path,
      fallbackName,
      writable,
      saveMode,
    })
  }

  /** Use the existing integrity-checked transfer without a native picker or
   * Blob download. The directory listing fixes the maximum allocation. */
  async function readFileForCopy(directory: string, entry: CopyEntry, signal: AbortSignal): Promise<File> {
    const session = fileCopySession.value
    if (!session || signal.aborted || !copyable(entry) || !copyDirectory(directory) ||
        channels.files?.readyState !== 'open') throw new Error('file copy unavailable')
    const name = entry.name
    const path = nextDirPath({ name, is_dir: true }, directory, false)
    if (!path || !inCopyDirectory(path, directory)) throw new Error('invalid file copy source')
    const id = 'copy-' + crypto.getRandomValues(new Uint32Array(4)).join('-')
    const bytes = new Uint8Array(entry.size)
    let offset = 0
    const abort = () => cancelDownload(id)
    signal.addEventListener('abort', abort, { once: true })
    try {
      const result = await downloadFileSingle({
        id, path, fallbackName: name, saveMode: 'stream', copySize: bytes.length,
        writable: {
          async write(chunk) {
            if (signal.aborted || chunk.byteLength > bytes.length - offset) {
              abort()
              throw new Error('source file changed during transfer')
            }
            bytes.set(chunk instanceof Uint8Array ? chunk : new Uint8Array(chunk), offset)
            offset += chunk.byteLength
          },
          async close() {
            if (offset !== bytes.length) throw new Error('incomplete file copy')
          },
          async abort() { bytes.fill(0) },
        },
      })
      if (signal.aborted || session !== fileCopySession.value || result.name !== name || result.bytes !== bytes.length) {
        throw new Error('file copy source changed')
      }
      return new File([bytes], name)
    } finally {
      signal.removeEventListener('abort', abort)
      bytes.fill(0)
    }
  }

  /** Download an entire folder from the host as a streaming zip.
   *  Supports automatic clean restart from byte 0 on transient DC drop when
   *  the browser's writable stream supports `truncate` + `seek` (Chrome/Edge). */
  async function downloadFolder(
    path: string,
    suggestedName?: string
  ): Promise<{ name: string; bytes: number }> {
    const ch = channels.files
    if (!ch || ch.readyState !== 'open') {
      throw new Error('files channel not open')
    }
    const prePickerGen = disconnectGeneration
    const prePickerSid = sessionId.value
    const prePickerAgentId = lastConnectArgs?.agentId ?? agent?.value?.id ?? null
    type ShowSaveFilePicker = (options?: {
      suggestedName?: string
      types?: { description?: string; accept: Record<string, string[]> }[]
    }) => Promise<{
      createWritable: () => Promise<SaveWritable>
    }>
    const showSavePicker = (window as unknown as { showSaveFilePicker?: ShowSaveFilePicker })
      .showSaveFilePicker
    if (typeof showSavePicker !== 'function') {
      throw new Error(
        'Folder downloads require Chrome / Edge (need streaming disk writes — Firefox / Safari fallback would OOM on large zips)'
      )
    }
    const rowId = `dlf-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`
    let wireId = rowId
    const folderBase = path.split(/[\\/]/).filter(Boolean).pop() ?? 'folder'
    const fallbackName = suggestedName ?? `${folderBase}.zip`

    let writable: SaveWritable | null = null
    try {
      const handle = await showSavePicker({
        suggestedName: fallbackName,
        types: [
          {
            description: rcT('remote.viewer.files.zipArchive'),
            accept: { 'application/zip': ['.zip'] },
          },
        ],
      })
      writable = await handle.createWritable()
    } catch (e) {
      throw e instanceof Error ? e : new Error(String(e))
    }

    const postPickerAgentId = lastConnectArgs?.agentId ?? agent?.value?.id ?? null
    if (
      disconnectGeneration !== prePickerGen ||
      sessionId.value !== prePickerSid ||
      postPickerAgentId !== prePickerAgentId ||
      !channels.files ||
      channels.files.readyState !== 'open'
    ) {
      await writable.abort('remote session changed while save picker was open').catch(() => {})
      throw new Error('remote session changed or disconnected while save dialog was open')
    }

    const canRestartStream =
      typeof writable.truncate === 'function' && typeof writable.seek === 'function'
    const MAX_FOLDER_RETRIES = 6
    const originGen = prePickerGen
    const originAgentId = prePickerAgentId

    return new Promise<{ name: string; bytes: number }>((resolve, reject) => {
      let wakeDcClosed: (() => void) | null = null
      const entry: DownloadEntry = {
        kind: 'download',
        status: 'pending',
        resolve,
        reject,
        saveMode: 'stream',
        writable,
        blobs: [],
        name: fallbackName,
        suggestedName: fallbackName,
        bytesReceived: 0,
        expectedSize: null,
        isFolder: true,
        segmentStartOffset: 0,
        segmentBytes: 0,
        segmentHasher: new StreamingSha256(),
        writeChain: Promise.resolve(),
        writeError: null,
        transferRowId: rowId,
        onDcClosed: canRestartStream
          ? () => {
              const w = wakeDcClosed
              wakeDcClosed = null
              w?.()
            }
          : undefined,
      }
      filesRegistry.set(wireId, entry)
      pushTransfer({
        id: rowId,
        kind: 'download',
        name: fallbackName,
        bytes: 0,
        total: null,
        status: 'queued',
      })

      const failFolder = (err: Error) => {
        const settled = settleEntry(wireId)
        if (settled?.kind === 'download') {
          if (wireId === activeDownloadId) activeDownloadId = null
          patchTransfer(rowId, { status: 'error', error: err.message })
          if (settled.writable) {
            void settled.writeChain
              .catch(() => {})
              .then(() => settled.writable?.abort(err.message).catch(() => {}))
          }
          settled.reject(err)
        }
      }

      const isFolderSettled = () => (entry.status as string) === 'settled'
      const isSameSession = () => {
        if (disconnectGeneration !== originGen) return false
        const curAgent = lastConnectArgs?.agentId ?? agent?.value?.id ?? null
        if (originAgentId && curAgent && curAgent !== originAgentId) return false
        return true
      }

      const runFolder = async (): Promise<void> => {
        let attempt = 0
        while (!isFolderSettled()) {
          if (!isSameSession()) {
            failFolder(new Error('disconnected or switched remote session'))
            return
          }
          const liveCh = channels.files
          if (!liveCh || liveCh.readyState !== 'open') {
            if (!supportsResume.value || !canRestartStream || attempt >= MAX_FOLDER_RETRIES) {
              failFolder(new Error('files channel closed'))
              return
            }
          } else {
            if (attempt > 0) {
              await entry.writeChain.catch(() => {})
              if (isFolderSettled() || (entry.status as string) === 'finalizing') return
              entry.bytesReceived = 0
              entry.segmentBytes = 0
              entry.segmentHasher.reset()
              entry.writeError = null
              await writable!.truncate!(0)
              await writable!.seek!(0)
            }
            if (channels.files !== liveCh || liveCh.readyState !== 'open') {
              if (!supportsResume.value || !canRestartStream || attempt >= MAX_FOLDER_RETRIES) {
                failFolder(new Error('files channel closed'))
                return
              }
            } else {
              entry.status = 'pending'
              entry.channel = liveCh
              // Arm DC-close waiter BEFORE sending so synchronous replies/closes cannot race.
              const dcClosedPromise = canRestartStream
                ? new Promise<void>((res) => {
                    if (isFolderSettled() || (entry.status as string) === 'finalizing') {
                      res()
                      return
                    }
                    wakeDcClosed = () => res()
                  })
                : null
              let sendFailed = false
              try {
                liveCh.send(JSON.stringify({ t: 'files:get-folder', id: wireId, path, format: 'zip' }))
              } catch (e) {
                sendFailed = true
                wakeDcClosed = null
                if (!supportsResume.value || !canRestartStream || attempt >= MAX_FOLDER_RETRIES) {
                  failFolder(e instanceof Error ? e : new Error(String(e)))
                  return
                }
              }
              if (!canRestartStream) return
              if (!sendFailed && dcClosedPromise) {
                await dcClosedPromise
                if (isFolderSettled() || (entry.status as string) === 'finalizing') return
                if (!supportsResume.value || attempt >= MAX_FOLDER_RETRIES) {
                  failFolder(new Error('files channel closed'))
                  return
                }
              }
            }
          }

          if (!isSameSession()) {
            failFolder(new Error('disconnected or switched remote session'))
            return
          }
          patchTransfer(rowId, {
            status: 'reconnecting',
            error: `attempt ${attempt + 1}/${MAX_FOLDER_RETRIES}`,
          })
          const backoffMs =
            attempt < RC_RECONNECT_LADDER_MS.length
              ? RC_RECONNECT_LADDER_MS[attempt]
              : RC_RECONNECT_STEADY_MS
          await new Promise((r) => setTimeout(r, backoffMs))
          if (isFolderSettled() || (entry.status as string) === 'finalizing') return
          if (!isSameSession()) {
            failFolder(new Error('disconnected or switched remote session'))
            return
          }
          const connected = await waitForConnected(Number.POSITIVE_INFINITY, originGen)
          if (!connected || !isSameSession()) {
            failFolder(new Error('files channel closed'))
            return
          }
          if (isFolderSettled() || (entry.status as string) === 'finalizing') return
          const fileChanOpen = await waitForFilesChannel(
            Number.POSITIVE_INFINITY,
            250,
            originGen,
          )
          if (!fileChanOpen || !isSameSession()) {
            failFolder(new Error('file channel did not re-open (operator disconnect?)'))
            return
          }
          if (isFolderSettled() || (entry.status as string) === 'finalizing') return
          filesRegistry.delete(wireId)
          wireId = `${rowId}-r${attempt + 1}`
          filesRegistry.set(wireId, entry)
          attempt += 1
        }
      }

      void runFolder().catch((err: unknown) => {
        failFolder(err instanceof Error ? err : new Error(String(err)))
      })
    })
  }

  function findRegistryKeyForTransfer(id: string): string | null {
    if (filesRegistry.has(id)) return id
    for (const [k, v] of filesRegistry.entries()) {
      if (v.transferRowId === id) return k
    }
    return null
  }

  /** Ask the agent to cancel an in-flight download and immediately settle
   *  locally (even while reconnecting, streaming windows, or running striped
   *  child connections). */
  function cancelDownload(id: string): void {
    const matchedKeys: string[] = []
    for (const [k, v] of filesRegistry.entries()) {
      if (k === id || v.transferRowId === id) {
        matchedKeys.push(k)
      }
    }
    const ch = channels.files
    if (ch && ch.readyState === 'open') {
      const wireIds = new Set<string>(matchedKeys)
      wireIds.add(id)
      for (const wireId of wireIds) {
        try {
          ch.send(JSON.stringify({ t: 'files:cancel', id: wireId }))
        } catch {
          /* dropped */
        }
      }
    }
    if (matchedKeys.length === 0) return
    const abortChains: Promise<void>[] = []
    let sharedWritable: SaveWritable | undefined
    let rowId = id
    for (const key of matchedKeys) {
      const settled = settleEntry(key)
      if (settled?.kind === 'download') {
        if (key === activeDownloadId) activeDownloadId = null
        if (settled.transferRowId) rowId = settled.transferRowId
        if (settled.writable) {
          sharedWritable = settled.writable
          abortChains.push(settled.writeChain.catch(() => {}))
        }
        settled.onDcClosed?.()
        settled.reject(new Error('cancelled by operator'))
      }
    }
    patchTransfer(rowId, {
      status: 'cancelled',
      error: 'cancelled by operator',
    })
    closeTransferFileChildren(rowId, 'cancelled by operator')
    if (sharedWritable) {
      void Promise.all(abortChains).then(() =>
        sharedWritable?.abort('cancelled by operator').catch(() => {}),
      )
    }
  }

  function cancelUpload(id: string): void {
    const key = findRegistryKeyForTransfer(id)
    const ch = channels.files
    if (ch && ch.readyState === 'open') {
      try {
        ch.send(JSON.stringify({ t: 'files:cancel', id: key ?? id }))
        if (key && key !== id) {
          ch.send(JSON.stringify({ t: 'files:cancel', id }))
        }
      } catch {
        /* dropped */
      }
    }
    if (!key) return
    const entry = filesRegistry.get(key)
    if (!entry || entry.kind !== 'upload' || entry.status === 'settled') return
    const settled = settleEntry(key)
    if (settled?.kind === 'upload') {
      const rowId = settled.transferRowId || id
      if (ch && ch.readyState === 'open' && rowId !== key && rowId !== id) {
        try {
          ch.send(JSON.stringify({ t: 'files:cancel', id: rowId }))
        } catch {
          /* dropped */
        }
      }
      patchTransfer(rowId, {
        status: 'cancelled',
        error: 'cancelled by operator',
      })
      closeTransferFileChildren(rowId, 'cancelled by operator')
      settled.onDcClosed?.()
      settled.reject(new Error('cancelled by operator'))
    }
  }

  function cancelTransfer(id: string): void {
    const key = findRegistryKeyForTransfer(id)
    if (!key) return
    const entry = filesRegistry.get(key)
    if (!entry) return
    if (entry.kind === 'upload') cancelUpload(id)
    else cancelDownload(id)
  }

  // --------------------------------------------------------------
  // Directory listing (Phase 3 of file-DC v2).
  //
  // Request/response keyed by req_id, like the clipboard:read flow.
  // 5 s timeout rejects stale requests so the drawer doesn't spin
  // forever if the host is unreachable or the agent lacks the new
  // capability (old 0.2.x agents will simply not reply).

  type DirEntry = {
    name: string
    is_dir: boolean
    size: number | null
    mtime_unix: number | null
  }
  type DirListing = {
    path: string
    parent: string | null
    entries: DirEntry[]
  }
  const pendingDirRequests = new Map<
    string,
    {
      channel?: RTCDataChannel
      resolve: (l: DirListing) => void
      reject: (e: Error) => void
      timer: ReturnType<typeof setTimeout>
    }
  >()
  function settleDirRequest(reqId: string): {
    resolve: (l: DirListing) => void
    reject: (e: Error) => void
  } | null {
    const p = pendingDirRequests.get(reqId)
    if (!p) return null
    clearTimeout(p.timer)
    pendingDirRequests.delete(reqId)
    return { resolve: p.resolve, reject: p.reject }
  }

  /** List a directory on the host. `path` is the absolute host path;
   *  empty string / "~" / "/" enumerates roots (logical drives on
   *  Windows; "/" on Unix). Resolves with the listing or rejects on
   *  timeout / dir-error. */
  function listDir(path: string): Promise<DirListing> {
    const ch = channels.files
    if (!ch || ch.readyState !== 'open') {
      return Promise.reject(new Error('files channel not open'))
    }
    const reqId = `ls-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`
    return new Promise<DirListing>((resolve, reject) => {
      const timer = setTimeout(() => {
        if (pendingDirRequests.has(reqId)) {
          pendingDirRequests.delete(reqId)
          reject(new Error('list_dir timed out (5 s) — host may not support remote browse'))
        }
      }, 5_000)
      pendingDirRequests.set(reqId, { channel: ch, resolve, reject, timer })
      try {
        ch.send(JSON.stringify({ t: 'files:dir', req_id: reqId, path }))
      } catch (e) {
        clearTimeout(timer)
        pendingDirRequests.delete(reqId)
        reject(e instanceof Error ? e : new Error(String(e)))
      }
    })
  }

  /** Upload multiple files sequentially. Each file is queued through
   *  `uploadOne`; the queue continues on individual failures so a
   *  bad file doesn't sink the rest. Resolves with one result per
   *  input file (in order) carrying either the agent-reported path +
   *  bytes (success) or an error message (failure).
   *
   *  Accepts either bare `File` items (flat upload — file lands in
   *  Downloads/) or `{ file, relPath }` pairs (folder upload — agent
   *  recreates the directory structure under Downloads/<root>/).
   *  Mixing is allowed — useful when a drag&drop event has both
   *  individual files and one or more folders. */
  type UploadResult =
    | { ok: true; name: string; path: string; bytes: number }
    | { ok: false; name: string; error: string }
  // `relPath` carries the folder-upload structure (file-DC v2.1).
  // `destPath` is the path-targeted upload root (file-DC v2.2) — when
  // set, the file lands under `<destPath>/`. The two stack: a folder
  // dropped onto a host directory recreates the source structure
  // under that target dir.
  type UploadInput =
    | File
    | { file: File; relPath?: string; destPath?: string }
  async function uploadFiles(
    items: UploadInput[],
    options?: { destPath?: string; childConnections?: number; copySignal?: AbortSignal }
  ): Promise<UploadResult[]> {
    const results: UploadResult[] = []
    for (const it of items) {
      const f: File = it instanceof File ? it : it.file
      const relPath: string | undefined = it instanceof File ? undefined : it.relPath
      // Per-item destPath wins; falls back to the call-level option.
      const destPath: string | undefined =
        (it instanceof File ? undefined : it.destPath) ?? options?.destPath
      const reportName = relPath ?? f.name
      try {
        const r = await uploadOne(f, relPath, destPath, {
          childConnections: options?.childConnections,
          copySignal: options?.copySignal,
        })
        results.push({ ok: true, name: reportName, path: r.path, bytes: r.bytes })
      } catch (e) {
        results.push({
          ok: false,
          name: reportName,
          error: e instanceof Error ? e.message : String(e),
        })
      }
    }
    return results
  }

  /** Recursively walk a `FileSystemEntry` (from
   *  `dataTransfer.items[i].webkitGetAsEntry()`) into a flat list of
   *  `{ file, relPath }` pairs ready for `uploadFiles`. The relative
   *  path uses forward slashes (matches what the agent expects on
   *  the wire). Skips dotfiles and symlinks for safety; caps the
   *  walk at 5000 files / 32 levels of depth to refuse pathological
   *  inputs (huge `node_modules` etc.) before they swamp the queue.
   *
   *  Returns `null` on entries that aren't directories (caller
   *  should treat as a single file via `entry.file()`). */
  type FolderWalkEntry = { file: File; relPath: string }
  async function walkFolderEntry(
    entry: FileSystemEntry,
    rootName: string
  ): Promise<FolderWalkEntry[]> {
    const out: FolderWalkEntry[] = []
    const MAX_FILES = 5000
    const MAX_DEPTH = 32
    type Pending = { entry: FileSystemEntry; relParent: string; depth: number }
    const queue: Pending[] = [{ entry, relParent: rootName, depth: 0 }]
    while (queue.length > 0) {
      const { entry: cur, relParent, depth } = queue.shift() as Pending
      if (depth > MAX_DEPTH) continue
      if (cur.name.startsWith('.')) continue // skip dotfiles / dotdirs
      if (cur.isFile) {
        const fileEntry = cur as FileSystemFileEntry
        const f: File = await new Promise((resolve, reject) =>
          fileEntry.file(resolve, reject)
        )
        out.push({ file: f, relPath: `${relParent}/${cur.name}` })
        if (out.length >= MAX_FILES) break
      } else if (cur.isDirectory) {
        const dirEntry = cur as FileSystemDirectoryEntry
        const reader = dirEntry.createReader()
        // readEntries pages — keep calling until it returns an empty array.
        let batch: FileSystemEntry[] = []
        do {
          batch = await new Promise<FileSystemEntry[]>((resolve, reject) =>
            reader.readEntries(resolve, reject)
          )
          for (const child of batch) {
            queue.push({
              entry: child,
              relParent: `${relParent}/${cur.name}`,
              depth: depth + 1,
            })
          }
        } while (batch.length > 0)
      }
    }
    return out
  }

  /** Send Ctrl+Alt+Del to the remote. The browser can't capture this
   *  key combo (the OS intercepts first), so callers typically wire
   *  this to a dedicated toolbar button. FR-97 P4a: to an agent that
   *  sends Windows' secure attention sequence, one `sas` frame, which
   *  the lock and sign-in screens answer; to any other, the three keys
   *  in the native order (`ctrlAltDelFrames`). */
  function sendCtrlAltDel() {
    for (const frame of ctrlAltDelFrames(agent?.value?.capabilities?.input)) {
      sendInput(frame as Record<string, unknown>)
    }
  }

  function prewarmTurnCredentials(
    agentId: string,
    orgId?: string | null,
  ): Promise<IceServer[]> {
    if (!isRcPreflightOptEnabled()) return Promise.resolve([])
    const path = turnCredsPath(agentId, expectedOrgTid(orgId, location.pathname))
    return fetchOrReuseTurnCredentials(path, true)
  }

  return {
    phase,
    error,
    errorCode,
    notice,
    /** FR-27 P10 - `'host'` when the person at the device ended the last session. */
    endedBy,
    sessionId,
    overrideReason,
    twoFactorCode,
    remoteStream,
    hasMedia,
    inputChannelOpen,
    inputGranted,
    clipboardGranted,
    recordGranted,
    recordRefused,
    recording,
    privacyGranted,
    privacyRefused,
    privacy,
    featuresRefused,
    fileCopySession,
    /** FR-100 P2a — the verdict on the last answer this page asked a device to sign. */
    peerAuth,
    trustPeerAuthKey,
    stats,
    quality,
    setQuality,
    cursor,
    connect,
    connectExternal,
    prewarmTurnCredentials,
    disconnect,
    /**
     * Current auto-reconnect attempt counter. 0 = not reconnecting;
     * 1..N = pending the Nth attempt's timer (or the Nth retry's
     * connect() call is in flight). The viewer can render
     * "Reconnecting (N/{RC_RECONNECT_LADDER_MS.length})..." while
     * `phase === 'reconnecting'`.
     */
    reconnectAttempt,
    /** FR-141 — soft restart/update recovery banner state (non-null while reconnecting after `rc:ended { limit: "restart" }`). */
    restartingDevice,
    /** FR-141 — cancel pending reconnect backoff and retry immediately (e.g. on `device:presence` online). */
    retryNowIfReconnecting,
    /** FR-130 - the session rides out the loss of its control socket (spec §4.5). */
    sessionHeld,
    /** FR-130 - the view's `<video>` frame callback: a frame presented, for `rc.resume`'s `gap_ms`. */
    notePaint,
    lastTtffMs,
    /**
     * S3 — sub-connected health. Non-null while `phase ===
     * 'connected'` but something is off: 'transport_unstable' (pc
     * left 'connected'), 'media_stalled' (keyframe probe
     * outstanding), 'signalling_offline' (WS down; media may still
     * flow P2P). The viewer renders a warning chip from this instead
     * of a dishonest solid-green "connected".
     */
    degraded,
    /**
     * Whether the host has signalled (via the `rc:host_locked`
     * control-DC message) that its input desktop has transitioned
     * to `winsta0\Winlogon`. Used by the viewer to render an
     * explicit "Host locked" badge alongside the video stream's
     * padlock overlay frame.
     */
    hostLocked,
    desktopNote,
    /** FR-97 P3b — what the lock screen does with input: the chip says it. */
    hostLockedInput,
    keepBusy,
    setKeepBusy,
    /** FR-108 — the device's answer to the latest display-match request. */
    displayMatchState,
    /** FR-109 — relative mode: true while the stage holds Pointer Lock. */
    relativeMouse,
    /** FR-109 P3 — the lock was taken by the auto-switch (the host hid its
     *  cursor), not from the toolbar. */
    relativeMouseAuto,
    /** FR-111 P4b-2 — set while a viewer dialog takes typing. */
    keyboardPaused,
    enterRelativeMouse,
    exitRelativeMouse,
    setRelativeMouseAllowed,
    touchMode,
    setTouchMode,
    /** FR-111 P3 — where the on-screen controls press. */
    touchControlsSink,
    /** Monotonic epoch incremented on `releaseHeldInputs()` to sync TouchControls. */
    inputReleaseEpoch,
    /** rc.87 — real encoder info from the agent (`rc:video-info`).
     *  Null on the legacy track / libvpx paths (no message); the
     *  badge falls back to a selection-derived label then. */
    videoInfo,
    mediaUnavailable,
    // FR-97 P3c-1 — why this session's audio track carries no sound, or null.
    audioUnavailable,
    mediaWaiting,
    inputReach,
    // FR-101 P4b-2b — the device's idle countdown (epoch ms, or null).
    idleEndsAt,
    dcDecoderCodec,
    // P6 — multi-user: arbiter state, ghost cursors, floor control.
    controlState,
    adminTakenOver,
    adminTakeoverActive,
    adminTakeoverOtherHolder,
    setAdminTakeover,
    peerCursors,
    requestControl,
    grantControl,
    dismissControlRequest,
    setInputMode,
    /**
     * Name of the input desktop the agent is currently bound to,
     * as reported by the SYSTEM-context worker via the
     * `rc:desktop_changed` control-DC message. `'Default'` is the
     * normal interactive desktop; `'Winlogon'` / `'Screen-saver'`
     * are secure desktops. Older agents never emit the message and
     * the ref stays at `'Default'`, which keeps the viewer
     * rendering only the existing `hostLocked` chip.
     */
    currentDesktop,
    /**
     * rc.23 — diagnostic surface. `agentLogs` holds the last
     * `rc:logs-fetch.reply` (null until first fetch); the UI renders
     * `lines` in a scrolling pre-block. `agentLogsLoading` flips
     * true while a request is in flight (drives a spinner).
     * `fetchAgentLogs(linesCount)` triggers a new request — operator
     * calls this from a toolbar button or auto-fetches when the log
     * dialog opens.
     */
    agentLogs,
    agentLogsLoading,
    fetchAgentLogs,
    // rc.NEXT — remote app selection & launch (virtual-desktop hosts).
    remoteWindows,
    launchableApps,
    appsCoverage,
    appsSupported,
    appsLoading,
    appsError,
    refreshApps,
    focusWindow,
    launchApp,
    attachInput,
    /** Wire `key_text` over the input DC (used by mobile keyboard +
     *  IME composition path). See [`sendKeyText`] for the full
     *  contract. */
    sendKeyText,
    /** Wire a HID `key` event over the input DC (used by mobile
     *  keyboard's special-key toolbar). See [`sendKey`] for the
     *  bitfield encoding. */
    sendKey,
    /** Wire a well-defined HID key press+release for Android navigation
     *  (`back` = Esc 0x29, `home` = Meta+Enter 0x28|0x08, `recents` = Alt+Tab 0x2b|0x04). */
    sendAndroidNav,
    /** Keyboard Lock (locked fullscreen): flag + engage/release.
     *  The view calls enable on fullscreenchange-enter (never awaited
     *  inline) and disable on exit/unmount. */
    keyboardLockActive,
    enableKeyboardLock,
    disableKeyboardLock,
    /** FR-13 (#789): mac-host Ctrl→Cmd translation — flag + the
     *  per-session toggle the toolbar renders for mac hosts only. */
    hostIsMac,
    ctrlAsCmd,
    /** rc.227 — remote keyboard-layout state (null on old agents /
     *  non-Windows hosts) + the manual switch sender. */
    remoteLayout,
    setRemoteLayout,
    sendClipboardToAgent,
    getAgentClipboard,
    /** v2 — text-or-image read (falls back to text-only on old
     *  agents). The Get-clipboard button uses this when the agent
     *  advertises the `images` cap. */
    getAgentClipboardRich,
    /** v2 — clipboard auto-sync toggle (persisted; default ON) +
     *  the permission-blocked latch the view surfaces as a snackbar. */
    clipboardAutoSyncEnabled,
    setClipboardAutoSyncEnabled,
    clipboardSyncBlocked,
    supportsClipboardEvents,
    supportsClipboardImages,
    supportsClipboardHtml,
    /** v2.2 — remote agent speaks RTF, and whether this machine has a
     *  local bridge to reach its own RTF clipboard (the Word↔Word
     *  full-fidelity path). `canUseNativeClipboard` = both true. */
    supportsClipboardNative,
    localClipboardBridge,
    canUseNativeClipboard,
    /** v2.2 — write a native (RTF) payload to THIS machine's clipboard
     *  via the local bridge. Used by the manual Get button so the view
     *  doesn't need bridge access. Returns true on success. */
    writeLocalNativeClipboard,
    sendCtrlAltDel,
    uploadFile,
    uploadFiles,
    walkFolderEntry,
    downloadFile,
    readFileForCopy,
    downloadFolder,
    concurrentDownloadChildren,
    setConcurrentDownloadChildren,
    concurrentUploadChildren,
    setConcurrentUploadChildren,
    fileChildRevoked,
    cancelDownload,
    cancelUpload,
    cancelTransfer,
    listDir,
    transfers,
    preferredCodec,
    setPreferredCodec,
    scaleMode,
    scaleCustomPercent,
    scrollAuto,
    setScaleMode,
    setScaleCustomPercent,
    setScrollAuto,
    resolution,
    setResolution,
    setFitDimensions,
    /** FR-119 P1 — the frame-rate pick, its options, and the agent's answer. */
    frameRate,
    frameRateChoices,
    frameRateAnswer,
    setFrameRate,
    renderPath,
    setRenderPath,
    webcodecsSupported,
    webcodecsActive,
    webcodecsCanvasEl,
    mediaIntrinsicW,
    mediaIntrinsicH,
    videoTransport,
    setVideoTransport,
    /** rc.190 — WebCodecs AV1 decode availability (gates the AV1 toggle). */
    av1Supported,
    /** rc.191 — display-match sender (agent switches its display mode to
     *  fit the viewer's stage; null restores). View owns the toggle. */
    sendDisplayMatch,
    /** rc.190 — whether this viewer HW-decodes the active session's codec
     *  (null = unknown / webrtc). The viewer half of the HW×HW badge. */
    viewerDecodeHw,
    /** Opt-in "receive host audio" flag (per-browser, persisted).
     *  Drives the recvonly audio transceiver + `audio_enabled` request
     *  field. Takes effect on next Connect. */
    audioEnabled,
    setAudioEnabled,
    /** The received host-audio stream (own MediaStream). View binds it
     *  to a hidden <audio autoplay> sink. Null until an Opus track
     *  arrives. */
    remoteAudioStream,
    /** True when autoplay-with-sound was blocked; view shows a one-
     *  click unmute affordance that calls `resumeAudioPlayback`. */
    audioAutoplayBlocked,
    resumeAudioPlayback,
    /** rc.62 — user's VP9 chroma preference ('auto' | 'yuv420' |
     *  'yuv444'). Drives the `chroma_pref` field of
     *  `rc:session.request` AND the vp9-444 worker's codec string
     *  selection. */
    vp9Chroma,
    setVp9Chroma,
    /** rc.199 — the viewer "Priority" dial + its setter (live; sent over the
     *  control DC). Balanced / Sharper (relay-cap override) / Smoother. */
    priority,
    setPriority,
    /** P7 — FSR sharpening mode ('auto' | 'on' | 'off') + its setter (live;
     *  posted to the active DC video worker) and the worker-reported active
     *  render path + backing size (for the "· FSR" pill / diag HUD). */
    sharpenMode,
    setSharpenMode,
    renderInfo,
    /** rc.199 — the unified Codec picker (computed over transport+chroma+
     *  preferredCodec+renderPath). Read for the picker's value; assign to
     *  apply a choice. Replaces the 4 transport toggles + 2 dropdowns. */
    codecChoice,
    /** loopback-TURN corp-relay opt-in (Phase 2, default OFF) + its setter.
     *  When on, `connect()` probes the local agent's loopback TURN and relays
     *  through it — bypasses the capped far-coturn relay on corp networks. */
    localRelayEnabled,
    setLocalRelayEnabled,
    vp9_444Supported,
    vp9_444Active,
    vp9_444FramesDecoded,
    vp9_444Stats,
    vp9_444CanvasEl,
    /** P7 — whether this browser decodes HEVC Rext 4:4:4 (gates the
     *  "HEVC · crisp text (4:4:4)" picker entry with the agent's
     *  hevc_chroma caps). */
    hevcRextSupported,
    h264High444Supported,
    /** rc.78 — HEVC over DataChannel (Option B). Same shape as the
     *  VP9-444 fields above; view can branch on which is active to
     *  decide which canvas/HUD to render. */
    hevcSupported,
    hevcActive,
    hevcFramesDecoded,
    hevcStats,
    hevcCanvasEl,
    /** P1 — per-hop pipeline diagnostics for the diag HUD
     *  (localStorage meshharbor-rc-diag-hud=1). */
    decodeDiag,
    /** Wave 2 — cursor-clip confinement, standby handover, recovery ladder & peer generation. */
    hostCursorClipped,
    standbyHandoverActive,
    recoveryTier,
    activePeerGen,
  }
}

/** Small base64 → Uint8Array helper. atob + TextDecoder would work
 *  but base64 decodes to a binary string that atob(str).charCodeAt(i)
 *  handles correctly; use the direct loop. Exported for tests. */
export function base64ToBytes(b64: string): Uint8Array {
  const bin = atob(b64)
  const out = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i)
  return out
}

/**
 * Inspect the browser's `RTCRtpReceiver.getCapabilities('video')` and
 * return the subset of codec mime types we care about for negotiation,
 * stripped to short names ("h264", "h265", "av1", "vp9", "vp8").
 *
 * Returns an empty array on browsers that don't expose
 * `getCapabilities` (older Safari/iOS) — the agent then falls back to
 * H.264-only. Each codec is reported once even if the browser
 * advertises multiple profile-level-id variants of it.
 *
 * Exported standalone so vitest can verify the filter without standing
 * up the full composable + WS store.
 */
export function inspectBrowserVideoCodecs(): string[] {
  // Static method. Older Safari may not have it.
  const getCaps = (
    globalThis as unknown as { RTCRtpReceiver?: { getCapabilities?: (k: string) => { codecs?: Array<{ mimeType?: string }> } | null } }
  ).RTCRtpReceiver?.getCapabilities
  if (typeof getCaps !== 'function') return []
  const caps = getCaps('video')
  if (!caps || !Array.isArray(caps.codecs)) return []
  // Codec mime types are case-insensitive per RFC 6381 ("video/H264").
  const seen = new Set<string>()
  for (const c of caps.codecs) {
    const mime = (c.mimeType || '').toLowerCase()
    if (!mime.startsWith('video/')) continue
    const name = mime.slice('video/'.length)
    // Filter to the codecs the agent's negotiation cares about.
    // RTX (retransmission), red (FEC), ulpfec, flexfec are RTP
    // mechanism codecs — not what we'd negotiate as the primary
    // video codec.
    if (['h264', 'h265', 'av1', 'vp9', 'vp8'].includes(name)) {
      seen.add(name)
    }
  }
  return Array.from(seen)
}

/**
 * Pure helper: extract a live-stats snapshot from an `RTCStatsReport`.
 *
 * Given the previous `bytesReceived` total and its wall-clock timestamp,
 * computes the delta bitrate over the interval and returns it along with
 * the new cumulative counters so the caller can feed them back on the
 * next poll. Extracted as a pure function so the bitrate/fps/codec
 * derivation can be unit-tested without a real PeerConnection.
 *
 * Bitrate is 0 on the first call (prevTsMs === 0): we need two
 * snapshots to derive a rate. `codec` comes from matching the
 * `inbound-rtp.codecId` against a `codec.id` in the same report.
 */
export function extractStatsSnapshot(
  report: RTCStatsReport,
  prevBytes: number,
  prevTsMs: number,
): { next: RcStats; bytes: number; tsMs: number } {
  let bytes = 0
  let tsMs = 0
  let fps = 0
  let codecId = ''
  const codecMap = new Map<string, string>()

  report.forEach((raw) => {
    // RTCStatsReport is typed loosely — narrow via `type`.
    const s = raw as { type?: string } & Record<string, unknown>
    if (s.type === 'inbound-rtp' && (s as { kind?: string }).kind === 'video') {
      bytes = typeof s.bytesReceived === 'number' ? s.bytesReceived : 0
      tsMs = typeof s.timestamp === 'number' ? s.timestamp : 0
      fps = typeof s.framesPerSecond === 'number' ? s.framesPerSecond : 0
      codecId = typeof s.codecId === 'string' ? s.codecId : ''
    } else if (s.type === 'codec') {
      const id = typeof s.id === 'string' ? s.id : ''
      const mime = typeof s.mimeType === 'string' ? s.mimeType : ''
      if (id) codecMap.set(id, mime)
    }
  })

  // mimeType shape: "video/H264" → strip the prefix for display.
  const mime = codecMap.get(codecId) || ''
  const codec = mime.replace(/^video\//i, '')

  let bitrate_bps = 0
  if (prevTsMs > 0 && tsMs > prevTsMs) {
    const dtSec = (tsMs - prevTsMs) / 1000
    bitrate_bps = Math.max(0, Math.round(((bytes - prevBytes) * 8) / dtSec))
  }

  return {
    next: { bitrate_bps, fps: Math.round(fps * 10) / 10, codec },
    bytes,
    tsMs,
  }
}

export const RC_SESSION_QUALITY_INTERVAL_MS = 15_000
export const RC_SESSION_QUALITY_MIN_PACKETS = 30

export type SessionCandidateType = 'relay' | 'srflx' | 'host' | 'prflx'

export interface SessionQualityPrev {
  packetsReceived: number
  packetsLost: number
  freezeCount: number
}

export interface SessionQualitySample {
  rx_loss_permille: number
  rtt_ms?: number
  freeze_count: number
  candidate_type?: SessionCandidateType
  delta_packets: number
  nextPrev: SessionQualityPrev
}

function normalizeCandidateType(raw: unknown): SessionCandidateType | undefined {
  if (raw === 'relay' || raw === 'srflx' || raw === 'host' || raw === 'prflx') {
    return raw
  }
  return undefined
}

function nonNegFinite(v: unknown): number {
  return typeof v === 'number' && Number.isFinite(v) && v >= 0 ? v : 0
}

/**
 * Pure extractor for `rc:session.quality` telemetry from `RTCStatsReport`.
 * Computes delta inbound video packet loss (`0..=1000` permille) and freeze
 * count relative to `prev`, plus the active candidate-pair RTT and ICE
 * candidate type (`relay` whenever either local or remote candidate is relay).
 */
export function extractSessionQualitySample(
  report: RTCStatsReport,
  prev?: SessionQualityPrev | null,
): SessionQualitySample {
  let bestVideoScore = -1
  let packetsReceived = 0
  let packetsLost = 0
  let freezeCount = 0

  let selectedPairId = ''
  const pairs = new Map<
    string,
    {
      state?: string
      nominated: boolean
      rttSec?: number
      localId?: string
      remoteId?: string
    }
  >()
  const candidateTypes = new Map<string, SessionCandidateType>()

  report.forEach((raw) => {
    const s = raw as { type?: string } & Record<string, unknown>
    if (s.type === 'inbound-rtp' && (s.kind === 'video' || s.mediaType === 'video')) {
      const rx = nonNegFinite(s.packetsReceived)
      const lost = nonNegFinite(s.packetsLost)
      const freezes = nonNegFinite(s.freezeCount)
      const score = rx + lost
      if (score > bestVideoScore) {
        bestVideoScore = score
        packetsReceived = rx
        packetsLost = lost
        freezeCount = freezes
      }
    } else if (s.type === 'transport' && typeof s.selectedCandidatePairId === 'string') {
      selectedPairId = s.selectedCandidatePairId
    } else if (s.type === 'candidate-pair' && typeof s.id === 'string') {
      pairs.set(s.id, {
        state: typeof s.state === 'string' ? s.state : undefined,
        nominated: s.nominated === true,
        rttSec:
          typeof s.currentRoundTripTime === 'number' && Number.isFinite(s.currentRoundTripTime)
            ? s.currentRoundTripTime
            : undefined,
        localId: typeof s.localCandidateId === 'string' ? s.localCandidateId : undefined,
        remoteId: typeof s.remoteCandidateId === 'string' ? s.remoteCandidateId : undefined,
      })
    } else if (
      (s.type === 'local-candidate' || s.type === 'remote-candidate') &&
      typeof s.id === 'string'
    ) {
      const ct = normalizeCandidateType(s.candidateType)
      if (ct) candidateTypes.set(s.id, ct)
    }
  })

  let activePair = selectedPairId ? pairs.get(selectedPairId) : undefined
  if (!activePair) {
    for (const pair of pairs.values()) {
      if (pair.nominated && pair.state === 'succeeded') {
        activePair = pair
        break
      }
    }
  }

  let rtt_ms: number | undefined
  let candidate_type: SessionCandidateType | undefined
  if (activePair) {
    if (activePair.rttSec !== undefined && activePair.rttSec >= 0) {
      rtt_ms = Math.round(activePair.rttSec * 1000)
    }
    const localType = activePair.localId ? candidateTypes.get(activePair.localId) : undefined
    const remoteType = activePair.remoteId ? candidateTypes.get(activePair.remoteId) : undefined
    if (localType === 'relay' || remoteType === 'relay') {
      candidate_type = 'relay'
    } else {
      candidate_type = localType ?? remoteType
    }
  }

  const counterReset =
    !prev ||
    packetsReceived < prev.packetsReceived ||
    packetsLost < prev.packetsLost ||
    freezeCount < prev.freezeCount
  const deltaRx = counterReset ? packetsReceived : packetsReceived - prev.packetsReceived
  const deltaLost = counterReset ? packetsLost : packetsLost - prev.packetsLost
  const deltaFreeze = counterReset ? freezeCount : freezeCount - prev.freezeCount
  const delta_packets = deltaRx + deltaLost
  const rx_loss_permille =
    delta_packets > 0
      ? Math.min(1000, Math.max(0, Math.round((deltaLost * 1000) / delta_packets)))
      : 0

  return {
    rx_loss_permille,
    rtt_ms,
    freeze_count: deltaFreeze,
    candidate_type,
    delta_packets,
    nextPrev: { packetsReceived, packetsLost, freezeCount },
  }
}

/**
 * Map a browser `MouseEvent.button` (0/1/2/3/4) to the agent's enum.
 */
function browserButton(n: number): 'left' | 'right' | 'middle' | 'back' | 'forward' {
  switch (n) {
    case 0: return 'left'
    case 1: return 'middle'
    case 2: return 'right'
    case 3: return 'back'
    case 4: return 'forward'
    default: return 'left'
  }
}

/** Decide whether to `preventDefault` on a keyboard event in the remote
 *  viewer. Three categories:
 *
 *  1. Unconditionally: `Tab` (would otherwise move focus out of the
 *     video and away from our key listeners) and plain `Backspace`
 *     (some browsers map to back-navigation on pages without a form).
 *
 *  2. Only when the pointer is over the video: common Ctrl/Cmd-shortcuts
 *     that the local browser would otherwise intercept (Ctrl+A select
 *     all, Ctrl+C/V/X clipboard, Ctrl+Z/Y undo/redo, Ctrl+F find,
 *     Ctrl+S save, Ctrl+P print, Ctrl+R reload). Outside the video
 *     the controller keeps normal browser UX — Ctrl+T to open a tab,
 *     Ctrl+W to close it, etc. — when NOT keyboard-locked.
 *
 *  3. Locked fullscreen (`keyboardLocked` — the Keyboard Lock API is
 *     active): suppress the local default for EVERY forwarded key so
 *     Alt+Tab / Win / Ctrl+W / Ctrl+T / F-keys act on the REMOTE.
 *     Escape is safe to suppress here — exiting fullscreen under
 *     Keyboard Lock is the browser's press-AND-HOLD gesture, which
 *     preventDefault cannot cancel; short Esc taps forward cleanly.
 *     IME events never reach this decision (`decideKeyAction` drops
 *     them first in `onKey`).
 *
 *  Ctrl+Alt+Del is reserved by the OS and cannot be intercepted by the
 *  browser — it's exposed via the dedicated toolbar button plus the
 *  RDP-convention Ctrl+Alt+End chord (see [`isRemoteSasChord`]).
 *  Exported so unit tests can lock the policy. */
export function shouldPreventDefault(
  ev: KeyboardEvent,
  pointerInside: boolean,
  keyboardLocked = false,
): boolean {
  if (keyboardLocked) return true
  if (ev.code === 'Tab') return true
  if (ev.code === 'Backspace' && !ev.ctrlKey && !ev.altKey && !ev.metaKey) return true
  if (!pointerInside) return false
  const cmd = ev.ctrlKey || ev.metaKey
  if (!cmd) return false
  // Keys the local browser would intercept; prevent so they only
  // forward to the remote.
  switch (ev.code) {
    case 'KeyA': case 'KeyC': case 'KeyV': case 'KeyX':
    case 'KeyZ': case 'KeyY':
    case 'KeyF': case 'KeyS': case 'KeyP': case 'KeyR':
      return true
    default:
      return false
  }
}

/** RDP-convention secure-attention chord: Ctrl+Alt+End sends
 *  Ctrl+Alt+Del to the remote (the literal chord is OS-reserved and
 *  never reaches the page on Windows viewers; on Linux/macOS viewers
 *  it CAN arrive, so accept it too). AltGraph carve-out: German and
 *  other AltGr layouts report ctrlKey+altKey while typing — AltGr+End
 *  must not fire a SAS. Meta excluded so Win+Ctrl+Alt combos don't
 *  trigger. Exported for the spec's chord matrix. */
export function isRemoteSasChord(
  ev: Pick<KeyboardEvent, 'code' | 'ctrlKey' | 'altKey' | 'metaKey'>,
  getModifierState: (key: string) => boolean = () => false,
): boolean {
  if (!ev.ctrlKey || !ev.altKey || ev.metaKey) return false
  if (getModifierState('AltGraph')) return false
  return ev.code === 'End' || ev.code === 'Delete'
}

/** Structural shape of the (Chromium-only) Keyboard Lock API —
 *  lib.dom.d.ts doesn't ship it. */
type KeyboardLockApi = {
  lock?: (keyCodes?: string[]) => Promise<void>
  unlock?: () => void
}

/** Feature-detect `navigator.keyboard.lock` (Chromium in a secure
 *  context). Firefox/Safari return false and the viewer degrades to
 *  the pointer-inside preventDefault policy. Injectable nav for
 *  tests. */
export function isKeyboardLockSupported(
  nav: { keyboard?: KeyboardLockApi } | undefined = typeof navigator === 'undefined'
    ? undefined
    : (navigator as Navigator & { keyboard?: KeyboardLockApi }),
): boolean {
  return !!nav?.keyboard && typeof nav.keyboard.lock === 'function'
}

/**
 * Translate `KeyboardEvent.code` (physical-key string, e.g. "KeyA",
 * "ArrowLeft") to a USB HID usage code on the Keyboard/Keypad page.
 *
 * The agent's enigo backend maps these back to OS-native scan codes,
 * which is what makes remote typing layout-independent.
 */
function kbdCodeToHid(code: string): number | null {
  // Letter row.
  if (code.startsWith('Key') && code.length === 4) {
    const ch = code.charCodeAt(3) - 'A'.charCodeAt(0)
    if (ch >= 0 && ch <= 25) return 0x04 + ch // a..z → 0x04..0x1d
  }
  // Digit row.
  if (code.startsWith('Digit') && code.length === 6) {
    const d = code.charCodeAt(5) - '0'.charCodeAt(0)
    // HID: 1..9 → 0x1e..0x26, 0 → 0x27
    if (d === 0) return 0x27
    if (d >= 1 && d <= 9) return 0x1e + d - 1
  }
  if (code === 'Enter') return 0x28
  if (code === 'Escape') return 0x29
  if (code === 'Backspace') return 0x2a
  if (code === 'Tab') return 0x2b
  if (code === 'Space') return 0x2c
  if (code === 'ArrowRight') return 0x4f
  if (code === 'ArrowLeft') return 0x50
  if (code === 'ArrowDown') return 0x51
  if (code === 'ArrowUp') return 0x52
  if (code === 'Home') return 0x4a
  if (code === 'End') return 0x4d
  if (code === 'PageUp') return 0x4b
  if (code === 'PageDown') return 0x4e
  if (code === 'Insert') return 0x49
  if (code === 'Delete') return 0x4c
  if (code === 'ControlLeft') return 0xe0
  if (code === 'ShiftLeft') return 0xe1
  if (code === 'AltLeft') return 0xe2
  if (code === 'MetaLeft') return 0xe3
  if (code === 'ControlRight') return 0xe4
  if (code === 'ShiftRight') return 0xe5
  if (code === 'AltRight') return 0xe6
  if (code === 'MetaRight') return 0xe7
  // Punctuation row. HID usages from "Keyboard/Keypad" Page (0x07).
  // These mostly reach the agent via KeyText now (printable + no
  // chord — see onKey), but we still need HID codes for the chord
  // path: e.g. Ctrl+, in some IDEs binds to "settings", which only
  // works if we forward the keypress with the chord modifier rather
  // than typing a literal ','. Without these mappings, those chords
  // were silently dropped pre-fix.
  if (code === 'Backquote') return 0x35
  if (code === 'Minus') return 0x2d
  if (code === 'Equal') return 0x2e
  if (code === 'BracketLeft') return 0x2f
  if (code === 'BracketRight') return 0x30
  if (code === 'Backslash') return 0x31
  if (code === 'Semicolon') return 0x33
  if (code === 'Quote') return 0x34
  if (code === 'Comma') return 0x36
  if (code === 'Period') return 0x37
  if (code === 'Slash') return 0x38
  if (code === 'IntlBackslash') return 0x64
  // Lock + system keys.
  if (code === 'CapsLock') return 0x39
  if (code === 'NumLock') return 0x53
  if (code === 'ScrollLock') return 0x47
  if (code === 'PrintScreen') return 0x46
  if (code === 'Pause') return 0x48
  if (code === 'ContextMenu') return 0x65
  // Numeric keypad (HID 0x53..0x63). agent's hid_to_key currently
  // falls through to Key::Other(code) for these; works enough that
  // chords with NumLock-off arrows make it through.
  if (code === 'NumpadDivide') return 0x54
  if (code === 'NumpadMultiply') return 0x55
  if (code === 'NumpadSubtract') return 0x56
  if (code === 'NumpadAdd') return 0x57
  if (code === 'NumpadEnter') return 0x58
  if (code === 'NumpadDecimal') return 0x63
  if (code.startsWith('Numpad') && code.length === 7) {
    const d = code.charCodeAt(6) - '0'.charCodeAt(0)
    // HID Numpad 1..9 → 0x59..0x61, Numpad 0 → 0x62.
    if (d === 0) return 0x62
    if (d >= 1 && d <= 9) return 0x59 + d - 1
  }
  // F1..F12
  if (code.startsWith('F') && code.length >= 2 && code.length <= 3) {
    const n = parseInt(code.slice(1), 10)
    if (n >= 1 && n <= 12) return 0x3a + n - 1
  }
  return null
}

/**
 * Pure helper: given a pointer clientX/clientY, the .video-frame bounding
 * rect, and the `<video>` element's intrinsic videoWidth/videoHeight,
 * return [0,1]-normalised coordinates relative to the *visible video
 * content* (accounting for the letterbox that `object-fit: contain`
 * produces when viewer and agent aspect ratios differ) plus a boolean
 * indicating whether the pointer is inside the visible region.
 *
 * Extracted so the math is unit-testable without a DOM.
 */
export function letterboxedNormalise(
  clientX: number,
  clientY: number,
  frame: { left: number; top: number; width: number; height: number },
  videoWidth: number,
  videoHeight: number,
): { x: number; y: number; insideVideo: boolean } {
  const clamp01 = (n: number) => Math.min(Math.max(n, 0), 1)

  if (!videoWidth || !videoHeight || !frame.width || !frame.height) {
    // No aspect ratio yet — fall back to frame-relative coords.
    const x = (clientX - frame.left) / Math.max(frame.width, 1)
    const y = (clientY - frame.top) / Math.max(frame.height, 1)
    return { x: clamp01(x), y: clamp01(y), insideVideo: true }
  }

  const videoAR = videoWidth / videoHeight
  const frameAR = frame.width / frame.height
  let visibleW: number, visibleH: number, offsetX: number, offsetY: number
  if (videoAR > frameAR) {
    visibleW = frame.width
    visibleH = frame.width / videoAR
    offsetX = 0
    offsetY = (frame.height - visibleH) / 2
  } else {
    visibleW = frame.height * videoAR
    visibleH = frame.height
    offsetX = (frame.width - visibleW) / 2
    offsetY = 0
  }

  const localX = clientX - frame.left - offsetX
  const localY = clientY - frame.top - offsetY
  const insideVideo =
    localX >= 0 && localX <= visibleW && localY >= 0 && localY <= visibleH
  return {
    x: clamp01(localX / Math.max(visibleW, 1)),
    y: clamp01(localY / Math.max(visibleH, 1)),
    insideVideo,
  }
}

/**
 * Pure helper for `original` / `custom` scale modes where the `<video>`
 * element is rendered without letterboxing — at its intrinsic size or
 * with a uniform CSS scale. Coordinates map directly against the
 * video element's bounding rect (which already includes scroll
 * offset and the custom CSS scale), normalised to `[0,1]` relative to
 * that rect.
 *
 * Unlike `letterboxedNormalise` this doesn't need to know the
 * intrinsic `videoWidth/videoHeight` — the bounding rect already
 * reflects the rendered size after scroll + scale, so a point at
 * normalised `(0.5, 0.5)` is always the middle of the remote frame.
 */
export function directVideoNormalise(
  clientX: number,
  clientY: number,
  videoRect: { left: number; top: number; width: number; height: number },
): { x: number; y: number; insideVideo: boolean } {
  const clamp01 = (n: number) => Math.min(Math.max(n, 0), 1)
  if (!videoRect.width || !videoRect.height) {
    return { x: 0, y: 0, insideVideo: false }
  }
  const localX = clientX - videoRect.left
  const localY = clientY - videoRect.top
  const insideVideo =
    localX >= 0 && localX <= videoRect.width &&
    localY >= 0 && localY <= videoRect.height
  return {
    x: clamp01(localX / videoRect.width),
    y: clamp01(localY / videoRect.height),
    insideVideo,
  }
}

/**
 * Outcome of routing a `KeyboardEvent` to either the layout-agnostic
 * `KeyText` path or the existing HID `Key` path. Pure function so the
 * decision tree is unit-testable without standing up the full
 * composable.
 *
 * `text`  — printable single character with no real-chord modifiers
 *           active. Forwarded to the agent as
 *           `InputMsg::KeyText { text }` → `enigo.text` → VK_PACKET on
 *           Windows. Layout-agnostic on the remote.
 * `key`   — chord, named key (Enter/F1/ArrowUp), Tab, or any printable
 *           release that already had its keydown emitted as `text`.
 *           Forwarded as `InputMsg::Key { code, down, mods }`.
 * `drop`  — IME composition events, printable keyup whose keydown was
 *           already a `text` (the agent press+releases atomically),
 *           and unmapped codes.
 */
export type KeyDecision =
  | { kind: 'text'; text: string }
  | { kind: 'key'; code: number; down: boolean; mods: number }
  | { kind: 'drop' }

/**
 * Decide which wire-format message (if any) to emit for a browser
 * `KeyboardEvent`. Encapsulates:
 *   - IME composition guard (drop)
 *   - AltGr-aware "real chord" classification
 *   - Printable single-char → `KeyText` (layout-agnostic)
 *   - Tab carve-out (stays HID for focus traversal)
 *   - Suppress keyup for printable+nochord (matched keydown was atomic)
 *   - Fallback to HID via `kbdCodeToHid`
 *
 * Exported for vitest. The `getModifierState` parameter is split out
 * so tests can drive `AltGraph` without needing a real DOM event
 * (KeyboardEventInit doesn't accept getModifierState in jsdom).
 */
export function decideKeyAction(
  ev: Pick<
    KeyboardEvent,
    'key' | 'code' | 'ctrlKey' | 'altKey' | 'metaKey' | 'shiftKey' | 'isComposing' | 'keyCode'
  >,
  down: boolean,
  getModifierState: (key: string) => boolean = () => false,
): KeyDecision {
  // IME composition: drop. Forwarding would double-type when the
  // matching `compositionend` text flows through.
  if (ev.isComposing || ev.keyCode === 229) return { kind: 'drop' }

  const altGr = getModifierState('AltGraph')
  const realChord =
    (ev.ctrlKey && !altGr) || (ev.altKey && !altGr) || ev.metaKey
  // Tab is excluded from the printable path on purpose: many remote
  // apps gate focus traversal on WM_KEYDOWN(VK_TAB) and wouldn't pick
  // up a U+0009 typed via VK_PACKET.
  const isPrintableSingleChar =
    !realChord && ev.key.length === 1 && ev.key !== '\t'

  if (down && isPrintableSingleChar) {
    return { kind: 'text', text: ev.key }
  }
  if (!down && isPrintableSingleChar) {
    // KeyText is press+release atomic on the agent — no release event.
    return { kind: 'drop' }
  }

  const code = kbdCodeToHid(ev.code)
  if (code === null) return { kind: 'drop' }
  const mods =
    (ev.ctrlKey ? 1 : 0) | (ev.shiftKey ? 2 : 0) | (ev.altKey ? 4 : 0) | (ev.metaKey ? 8 : 0)
  return { kind: 'key', code, down, mods }
}

/**
 * FR-13 (#789): wholesale Ctrl→Cmd substitution for macOS hosts.
 *
 * A Windows/Linux viewer's Ctrl chords reach a mac host as literal
 * Control — which is SIGINT in a terminal and Emacs bindings in Cocoa
 * text views, never copy/paste. macOS's primary modifier is Command, so
 * when enabled the LEFT/RIGHT CONTROL usages (0xe0/0xe4) are rewritten
 * to LeftGui (0xe3 — `Key::Meta` → kVK_Command on the agent, mapped
 * since 0.1.x, so every deployed agent understands it). This is the
 * same trade RustDesk/CRD/Parsec ship as "translate mode": Ctrl+C in a
 * remote mac Terminal becomes Cmd+C (copy) — the per-session toggle
 * restores literal Ctrl for terminal work.
 *
 * The release half is keyed on what was actually SENT, not on the
 * toggle's current value — flipping the toggle mid-hold must release
 * the key the host believes is down, or Cmd sticks.
 */
export interface CtrlSubState {
  ctrlHeldAsCmd: boolean
  /** Per-original-HID map (`0xe0`/`0xe4` → transmitted HID) so overlapping
   *  Left Ctrl + Right Ctrl on macOS hosts always release the exact HID code
   *  that was pressed, even across mid-hold toggle flips. */
  held?: Map<number, number>
}

export function isModifierHid(code: number): boolean {
  return code >= 0xe0 && code <= 0xe7
}

/** Browser-chrome shortcuts that steal focus / navigate when pressed while
 *  `!pointerInside && !keyboardLockActive`. Releasing held modifiers and
 *  letting the browser own these prevents stuck keys on the remote host. */
export function isBrowserChromeShortcut(
  ev: Pick<KeyboardEvent, 'code' | 'ctrlKey' | 'altKey' | 'metaKey'>,
  getModifierState: (key: string) => boolean = () => false,
): boolean {
  const altGr = getModifierState('AltGraph')
  const cmd = (ev.ctrlKey && !altGr) || ev.metaKey
  if (cmd) {
    switch (ev.code) {
      case 'KeyL': case 'KeyT': case 'KeyW': case 'KeyN':
      case 'KeyF': case 'KeyG': case 'KeyH': case 'KeyJ':
      case 'KeyK': case 'KeyO': case 'KeyP': case 'KeyR':
      case 'KeyS': case 'KeyU': case 'Tab':
      case 'Digit1': case 'Digit2': case 'Digit3': case 'Digit4':
      case 'Digit5': case 'Digit6': case 'Digit7': case 'Digit8':
      case 'Digit9':
        return true
      default:
        return false
    }
  }
  if (ev.altKey && !altGr) {
    return (
      ev.code === 'KeyD' ||
      ev.code === 'ArrowLeft' ||
      ev.code === 'ArrowRight' ||
      ev.code === 'Home'
    )
  }
  return ev.code === 'F6' || ev.code === 'F12'
}

export function translateModifierForHost(
  code: number,
  down: boolean,
  enabled: boolean,
  state: CtrlSubState,
): number {
  if (code !== 0xe0 && code !== 0xe4) return code
  if (!state.held) state.held = new Map()
  if (down) {
    const sent = enabled ? 0xe3 : code
    state.held.set(code, sent)
    state.ctrlHeldAsCmd = Array.from(state.held.values()).includes(0xe3)
    return sent
  }
  const prev = state.held.get(code)
  if (prev !== undefined) {
    state.held.delete(code)
    state.ctrlHeldAsCmd = Array.from(state.held.values()).includes(0xe3)
    return prev
  }
  if (state.ctrlHeldAsCmd) {
    state.ctrlHeldAsCmd = false
    return 0xe3
  }
  return code
}

/** Whether a pointer/wheel event's target is the viewer's own UI drawn over
 *  the video (the "cannot capture" panel, or anything marked `data-rc-ui`),
 *  which the stage must leave alone instead of forwarding to the host. */
export function isOverlayUiTarget(target: EventTarget | null): boolean {
  const el = target as Element | null
  return typeof el?.closest === 'function' && el.closest('.no-media-overlay, [data-rc-ui]') !== null
}

/** Well-defined USB HID Usage Page 0x07 mappings for the floating Android
 *  navigation bar (`Back`, `Home`, `Recents`). Sent via `sendKey` as
 *  `{ t: 'key', code, down, mods }` press+release pairs so Android hosts
 *  map them 1:1 to `GLOBAL_ACTION_BACK` / `HOME` / `RECENTS`.
 *  `mods` bitfield: `0x01`=Ctrl, `0x02`=Shift, `0x04`=Alt, `0x08`=Meta. */
export type AndroidNavAction = 'back' | 'home' | 'recents'

export const ANDROID_NAV_KEYS: Readonly<
  Record<AndroidNavAction, Readonly<{ code: number; mods: number }>>
> = {
  back: { code: 0x29, mods: 0x00 }, // HID Escape
  home: { code: 0x28, mods: 0x08 }, // HID Meta + Enter
  recents: { code: 0x2b, mods: 0x04 }, // HID Alt + Tab
}

export { browserButton, kbdCodeToHid }
