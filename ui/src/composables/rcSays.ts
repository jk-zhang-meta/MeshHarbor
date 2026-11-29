// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
/**
 * FR-131 P3 — the sentences `useRemoteControl` puts in `error`, `notice` and
 * `appsError` from inside the composable, in the reader's language.
 *
 * The composable's pure helpers (`friendlyRcError`, `friendlyEndReason`,
 * `mediaWaitingCopy` and the rest) translate themselves. What is left is a
 * handful of constants and literals set inside the session machinery, which
 * is shared with other work in flight; rather than edit that machinery, the
 * viewer names each one here, by the constant itself or by its exact words,
 * and shows the translation. Anything else — the server's or the device's
 * own prose — is shown as it came.
 *
 * ⚠️ A literal here must stay byte-identical to the composable's;
 * `rcSays.spec.ts` reads the composable's source and fails when one drifts,
 * so a reworded message cannot silently fall back to English.
 */
type Translate = (key: string, named?: Record<string, unknown>) => string

/** The composable's exported constant strings, mapped to i18n keys.
 *  Kept as self-contained strings (no runtime import from `useRemoteControl`)
 *  so views whose unit tests mock `useRemoteControl` can still import `rcSays`.
 *  `rcSays.spec.ts` asserts every exported constant from `useRemoteControl`
 *  matches its entry here. */
const CONSTANTS: ReadonlyMap<string, string> = new Map([
  [
    'This session needs a fresh login. Connect again with the device password.',
    'remote.viewer.says.externalLoginGone',
  ],
  [
    'The device could not be verified, so the session was not started. Nothing was shown or sent.',
    'remote.viewer.says.externalAnswerUnsealed',
  ],
  [
    'The session ended. A session from outside the organization cannot resume on its own: connect again with the device password.',
    'remote.viewer.says.externalSessionEnded',
  ],
  [
    "The device's answer carried a signature that does not verify for this session, so the session was not started. Nothing was shown or sent.",
    'remote.viewer.says.peerAuthBadSignature',
  ],
  ['zone requires mesh controller', 'remote.viewer.says.zoneRequiresMesh'],
  ['zone needs local access', 'remote.viewer.says.zoneNeedsLocalAccess'],
  [
    'Remote apps are not available on this host. This agent did not say why (agents older than FR-56 AC10 carry no reason) — run `meshharbord apps-probe` on the host.',
    'remote.viewer.says.appsNoReason',
  ],
])

/** Literals set inside the composable, word for word. Exported for the drift
 *  test. */
export const RC_LITERALS: Readonly<Record<string, string>> = {
  'connection timed out': 'remote.viewer.says.timedOut',
  'peer connection failed': 'remote.viewer.says.peerFailed',
  'session setup raced teardown': 'remote.viewer.says.raced',
  'signalling error': 'remote.viewer.says.signalling',
  'createOffer failed': 'remote.viewer.says.createOfferFailed',
  'setRemoteDescription failed': 'remote.viewer.says.setRemoteDescFailed',
  "Rerouting to your device's server...": 'remote.viewer.says.rerouting',
  'Still reaching your device through the cluster. Retrying automatically...': 'remote.viewer.says.stillReaching',
  'apps list failed': 'remote.viewer.says.appsFailed',
  'control DC not open — not connected to agent': 'remote.viewer.says.controlDcNotOpen',
  'rc:logs-fetch timed out after 30 s — agent might be on rc.22 or older, or its log read is being held by the AV scanner':
    'remote.viewer.says.logsTimedOut',
  'malformed apps request': 'remote.viewer.says.appsMalformed',
  'apps request timed out (10 s) — agent may predate rc:apps.*': 'remote.viewer.says.appsTimedOut',
  'files channel not open': 'remote.viewer.says.filesChannelNotOpen',
  'files channel closed mid-resume': 'remote.viewer.says.filesClosedMidResume',
  'agent dir error': 'remote.viewer.says.agentDirError',
  'list_dir timed out (5 s) — host may not support remote browse': 'remote.viewer.says.listDirTimedOut',
  'cancelled by operator': 'remote.viewer.says.cancelledByOperator',
  'remote session changed or disconnected while save dialog was open': 'remote.viewer.says.sessionChangedSaveDialog',
  'Folder downloads require Chrome / Edge (need streaming disk writes — Firefox / Safari fallback would OOM on large zips)':
    'remote.viewer.says.folderDownloadBrowser',
  'clipboard channel not open': 'remote.viewer.says.clipboardChannelNotOpen',
  'agent clipboard error': 'remote.viewer.says.agentClipboardError',
  'agent did not respond to clipboard:read within 5s': 'remote.viewer.says.clipboardTimeout5s',
  'agent did not respond to clipboard:read within 15s': 'remote.viewer.says.clipboardTimeout15s',
  'files channel disconnected during windowed download': 'remote.viewer.says.filesDisconnectedDownload',
  'child upload channel closed during send': 'remote.viewer.says.childUploadClosed',
  'child upload aborted': 'remote.viewer.says.childUploadAborted',
  'child download aborted': 'remote.viewer.says.childDownloadAborted',
  'file size probe timed out': 'remote.viewer.says.fileSizeProbeTimedOut',
  'download SHA-256 verification failed: malformed digest in files:eof': 'remote.viewer.says.downloadShaMalformed',
}

/** Literals with a number in them: the composable's template, as a pattern,
 *  and the key that says it. Exported for the drift test, which checks each
 *  `source` against the composable. */
export const RC_PATTERNS: readonly { source: string; re: RegExp; key: string; names: string[] }[] = [
  {
    source: 'No video from this device after ${deadAirStreak.value} attempts — retrying every ${Math.round(delay / 1000)}s. Its network may be blocking the connection.',
    re: /^No video from this device after (\d+) attempts — retrying every (\d+)s\. Its network may be blocking the connection\.$/,
    key: 'remote.viewer.says.deadAir',
    names: ['n', 's'],
  },
  {
    source: "This device's processor cannot keep up with VP9 (${swFps} fps measured) - switching to H.264...",
    re: /^This device's processor cannot keep up with VP9 \(([\d.]+) fps measured\) - switching to H\.264\.\.\.$/,
    key: 'remote.viewer.says.vp9Slow',
    names: ['fps'],
  },
]

/** `text` in the reader's language when the viewer knows it; as it came
 *  otherwise (the server's or the device's own words). */
export function rcSays(text: string | null | undefined, t: Translate): string {
  if (!text) return ''
  const key = CONSTANTS.get(text) ?? RC_LITERALS[text]
  if (key) return t(key)
  for (const p of RC_PATTERNS) {
    const m = p.re.exec(text)
    if (m) return t(p.key, Object.fromEntries(p.names.map((n, i) => [n, m[i + 1]])))
  }
  return text
}
