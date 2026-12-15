// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
/*
 * FR-27 — the consent panel's logic.
 *
 * Polls the daemon (through the tray backend) for pending prompts and renders
 * the first one. Self-contained: no app shell, no router, no shared store —
 * this window has to work when the main window has never been opened.
 *
 * The KINDS are not the same question. "Approve" over a screen share and
 * "Approve" over a command running as SYSTEM/root deserve different words, and
 * before FR-27 exec and SSH prompts reached no UI at all, so there was nothing
 * to get wrong. An ABSENT kind means a pre-FR-27 daemon, which only ever wrote
 * remote-control prompts — hence `rc` as the fallback, not "unknown".
 */
;(function () {
  const invoke = (name, payload) => window.__TAURI__.core.invoke(name, payload || {})
  const t = (key, params, fallback) =>
    window.MeshHarborI18n ? window.MeshHarborI18n.t(key, params) : fallback

  const KIND_KEYS = {
    rc: {
      titleKey: 'consent.rc.title',
      titleFallback: 'Remote control request',
      verbKey: 'consent.rc.verb',
      verbFallback: 'is requesting to control this device',
    },
    exec: {
      titleKey: 'consent.exec.title',
      titleFallback: 'Command execution request',
      verbKey: 'consent.exec.verb',
      verbFallback: 'wants to run a command on this device',
    },
    ssh: {
      titleKey: 'consent.ssh.title',
      titleFallback: 'SSH session request',
      verbKey: 'consent.ssh.verb',
      verbFallback: 'wants to open an SSH session on this device',
    },
    // FR-85 P3b — a controller already in a session asks to keep a COPY of the
    // screen. Its own question: seeing and recording are different answers.
    record: {
      titleKey: 'consent.record.title',
      titleFallback: 'Screen recording request',
      verbKey: 'consent.record.verb',
      verbFallback: 'wants to record this screen',
    },
  }

  const $ = (id) => document.getElementById(id)
  const GUI_ERROR_PREFIX = '__MH_GUI_ERR__:'
  const GUI_ERROR_I18N = {
    SERVICE_UNAVAILABLE: ['err.serviceUnavailable', 'The device service is unavailable.'],
    SERVICE_BUSY: ['err.serviceBusy', 'The device service is busy. Try again shortly.'],
    NOT_ALLOWED: ['err.notAllowed', 'This action isn’t available here.'],
    ADMIN_REQUIRED: ['err.adminRequired', 'This action requires a device administrator.'],
    POLICY_BLOCKED: ['err.policyBlocked', 'Device policy blocks this action.'],
    SERVER_UNREACHABLE: ['err.serverUnreachable', 'Couldn’t reach the server. Try again.'],
    SERVER_TRUST: ['err.serverTrust', 'Couldn’t verify the server.'],
    SERVER_URL_INVALID: ['err.serverUrlInvalid', 'Enter a valid server URL.'],
    REAUTH_REQUIRED: ['err.reauthRequired', 'The saved credentials couldn’t be opened. Sign in again.'],
    INCOMPATIBLE_SERVICE: ['err.incompatibleService', 'Update MeshHarbor to use this feature.'],
    ENCODER_UNAVAILABLE: ['err.encoderUnavailable', 'Video encoding information is unavailable.'],
    INVITE_INVALID: ['err.inviteInvalid', 'This invite code is invalid.'],
    INVITE_EXPIRED: ['err.inviteExpired', 'This invitation has expired.'],
    INVITE_REVOKED: ['err.inviteRevoked', 'This invitation was revoked.'],
    SIGNIN_TIMEOUT: ['err.signinTimeout', 'The sign-in request timed out. Start again.'],
    PROFILE_BUSY: ['err.profileBusy', 'Another account operation is already in progress. Try again shortly.'],
    PROFILE_STALE: ['err.profileStale', 'Account state changed. Refresh and try again.'],
    PROFILE_NEEDS_SIGNIN: ['err.profileNeedsSignin', 'Sign in with {account} to reconnect this profile.'],
    CANCELLED: ['err.cancelled', 'Cancelled.'],
    UNEXPECTED: ['err.unexpected', 'Something went wrong. Try again.'],
  }

  function parsePanelGuiError(err) {
    if (!err) return null
    if (typeof err === 'object' && typeof err.code === 'string') {
      const code = String(err.code).trim().toUpperCase()
      if (Object.prototype.hasOwnProperty.call(GUI_ERROR_I18N, code)) {
        return {
          code,
          reference_id: err.reference_id ? String(err.reference_id) : null,
          params: err.params && typeof err.params === 'object' ? err.params : null,
        }
      }
      if (typeof err.message === 'string' && err.message.trim()) return parsePanelGuiError(err.message)
      return null
    }
    const raw =
      typeof err === 'object' && 'message' in err ? String(err.message || '').trim() : String(err || '').trim()
    if (!raw) return null
    const prefixIdx = raw.indexOf(GUI_ERROR_PREFIX)
    const jsonPart =
      prefixIdx >= 0
        ? raw.slice(prefixIdx + GUI_ERROR_PREFIX.length).trim()
        : raw.startsWith('{') && raw.endsWith('}')
          ? raw
          : null
    if (!jsonPart) return null
    try {
      const parsed = JSON.parse(jsonPart)
      if (parsed && typeof parsed === 'object' && typeof parsed.code === 'string') {
        const code = String(parsed.code).trim().toUpperCase()
        if (prefixIdx < 0 && !Object.prototype.hasOwnProperty.call(GUI_ERROR_I18N, code)) {
          return typeof parsed.message === 'string' && parsed.message.trim()
            ? parsePanelGuiError(parsed.message)
            : null
        }
        return {
          code,
          reference_id: parsed.reference_id ? String(parsed.reference_id) : null,
          params: parsed.params && typeof parsed.params === 'object' ? parsed.params : null,
        }
      }
    } catch (_) {
      /* invalid JSON */
    }
    return null
  }

  function formatPanelGuiError(err) {
    const parsed = parsePanelGuiError(err)
    if (parsed) {
      const entry = GUI_ERROR_I18N[parsed.code] || GUI_ERROR_I18N.UNEXPECTED
      const params = parsed.params ? { ...parsed.params } : {}
      if (parsed.code === 'PROFILE_NEEDS_SIGNIN' && !params.account) {
        params.account = t('sb.account.signedInFallback', null, 'your account')
      }
      let msg = t(entry[0], params, entry[1])
      if (parsed.reference_id) {
        msg += ' · ' + t('err.reference', { id: parsed.reference_id }, 'Reference ' + parsed.reference_id)
      }
      return msg
    }
    const raw =
      err && typeof err === 'object' && 'message' in err ? String(err.message || '').trim() : String(err || '').trim()
    const low = raw.toLowerCase()
    if (
      low.includes('person-at-the-device') ||
      low.includes('permission denied') ||
      low.includes('not allowed') ||
      low.includes('access denied') ||
      low.includes('unauthorized') ||
      low.includes('forbidden')
    ) {
      return t(GUI_ERROR_I18N.NOT_ALLOWED[0], null, GUI_ERROR_I18N.NOT_ALLOWED[1])
    }
    if (low.includes('cancel')) {
      return t(GUI_ERROR_I18N.CANCELLED[0], null, GUI_ERROR_I18N.CANCELLED[1])
    }
    if (
      low.includes('localapi error') ||
      low.includes('daemon_unreachable') ||
      low.includes('service offline') ||
      low.includes('not running') ||
      low.includes('broken pipe') ||
      low.includes('pipe busy') ||
      low.includes('econnrefused') ||
      low.includes('connection refused') ||
      low.includes('service unavailable')
    ) {
      return t(GUI_ERROR_I18N.SERVICE_UNAVAILABLE[0], null, GUI_ERROR_I18N.SERVICE_UNAVAILABLE[1])
    }
    if (low.includes('timed out') || low.includes('timeout')) {
      return t(GUI_ERROR_I18N.SIGNIN_TIMEOUT[0], null, GUI_ERROR_I18N.SIGNIN_TIMEOUT[1])
    }
    return t(GUI_ERROR_I18N.UNEXPECTED[0], null, GUI_ERROR_I18N.UNEXPECTED[1])
  }

  function normalizeAppearance(mode) {
    const m = String(mode || '').trim().toLowerCase()
    return m === 'light' || m === 'dark' ? m : 'system'
  }

  function applyAppearance(mode) {
    const normalized = normalizeAppearance(mode)
    if (document.documentElement && document.documentElement.dataset) {
      document.documentElement.dataset.theme = normalized
    }
    if (document.body && document.body.dataset) {
      document.body.dataset.theme = normalized
    }
    return normalized
  }

  async function initAppearance() {
    applyAppearance('system')
    try {
      const evApi = window.__TAURI__ && window.__TAURI__.event
      if (evApi && typeof evApi.listen === 'function') {
        await evApi.listen('meshharbor:appearance', (ev) => {
          const payload = ev && ev.payload !== undefined ? ev.payload : ev
          if (typeof payload === 'string') applyAppearance(payload)
          else if (payload && typeof payload.mode === 'string') applyAppearance(payload.mode)
        })
      }
    } catch (_) {
      /* event API unavailable */
    }
    try {
      const mode = await invoke('cmd_ui_appearance_get')
      if (typeof mode === 'string') applyAppearance(mode)
    } catch (_) {
      /* appearance command unavailable */
    }
  }

  let active = null // session id currently rendered
  let currentPrompt = null // full pending object so language switches can re-render
  let expiresAt = 0 // unix ms, 0 = unknown
  let busy = false
  let lastError = null
  let panelEpoch = 0
  let pollSeq = 0
  let authMode = null
  let lastIdentityEpoch = null
  let lastIdentityKey = undefined
  let lastProfileId = undefined
  let authEventSeen = false

  function normalizeAuthMode(payload) {
    if (!payload || typeof payload !== 'object') return null
    const rawMode = payload.mode || payload.state
    if (typeof rawMode === 'string') {
      const m = rawMode.trim()
      if (m === 'idle' || m === 'standby' || m === 'signed_out' || m === 'signedOut') return 'idle'
      if (m === 'reauthRequired' || m === 'reauth_required') return 'reauthRequired'
      if (m === 'guest' || m === 'invited_only' || m === 'invitedOnly') return 'guest'
      if (m === 'signedIn' || m === 'signed_in') return 'signedIn'
      if (m === 'booting') return 'booting'
    }
    if (payload.phase === 'reauthRequired') return 'reauthRequired'
    if (payload.phase === 'checking') return 'booting'
    if (typeof payload.signed_in === 'boolean') {
      if (payload.signed_in) return 'signedIn'
      const invCount =
        payload.invitations_count !== undefined && payload.invitations_count !== null
          ? payload.invitations_count
          : payload.guest_invite_count
      if (typeof invCount === 'number' && invCount > 0) return 'guest'
      return 'idle'
    }
    return null
  }

  function extractIdentityEpoch(payload) {
    if (!payload || typeof payload !== 'object') return null
    for (const key of ['identity_epoch', 'identityEpoch', 'auth_epoch', 'authEpoch']) {
      if (typeof payload[key] === 'number' && Number.isFinite(payload[key])) {
        return payload[key]
      }
    }
    return null
  }

  function isBlockedAuthMode(mode) {
    return mode === 'idle' || mode === 'reauthRequired' || mode === 'booting'
  }

  function setActionButtons(visible, disabled) {
    for (const id of ['p-deny', 'p-approve']) {
      const btn = $(id)
      if (!btn) continue
      btn.hidden = !visible
      btn.disabled = Boolean(disabled)
    }
  }

  function clearPrompt() {
    active = null
    currentPrompt = null
    expiresAt = 0
    busy = false
    lastError = null
    const setFieldText = (id, text) => {
      const el = $(id)
      if (el) el.textContent = text
    }
    const setFieldHidden = (id, hidden) => {
      const el = $(id)
      if (el) el.hidden = hidden
    }
    setFieldText('p-title', t('panel.consentTitle', null, 'Remote control request'))
    setFieldText('p-verb', '')
    setFieldText('p-who', '')
    setFieldText('p-org', '')
    setFieldHidden('p-org-row', true)
    setFieldText('p-detail', '')
    setFieldHidden('p-detail-row', true)
    setFieldText('p-perms', '')
    setFieldHidden('p-perms-row', true)
    paintCountdown()
    setActionButtons(false, true)
  }

  function applyAuthPayload(raw, opts) {
    const payload = raw && raw.payload !== undefined ? raw.payload : raw
    if (!payload || typeof payload !== 'object') return
    const isSeed = Boolean(opts && opts.seed)
    const nextEpoch = extractIdentityEpoch(payload)
    const nextMode = normalizeAuthMode(payload)
    const nextKey = 'identity_key' in payload
      ? payload.identity_key || null
      : 'identityKey' in payload
        ? payload.identityKey || null
        : undefined
    const nextProfile = 'active_profile_id' in payload
      ? payload.active_profile_id || null
      : 'activeProfileId' in payload
        ? payload.activeProfileId || null
        : undefined

    if (nextEpoch !== null && lastIdentityEpoch !== null && nextEpoch < lastIdentityEpoch) {
      return
    }

    const epochChanged = nextEpoch !== null && nextEpoch !== lastIdentityEpoch
    const modeChanged = nextMode !== null && nextMode !== authMode
    const keyChanged = nextKey !== undefined && lastIdentityKey !== undefined && nextKey !== lastIdentityKey
    const profileChanged = nextProfile !== undefined && lastProfileId !== undefined && nextProfile !== lastProfileId
    const blocked = isBlockedAuthMode(nextMode)

    if (nextEpoch !== null) lastIdentityEpoch = nextEpoch
    if (nextMode !== null) authMode = nextMode
    if (nextKey !== undefined) lastIdentityKey = nextKey
    if (nextProfile !== undefined) lastProfileId = nextProfile

    if (isSeed) {
      if (blocked) {
        panelEpoch += 1
        pollSeq += 1
        clearPrompt()
      }
      return
    }

    if (blocked || epochChanged || modeChanged || keyChanged || profileChanged) {
      panelEpoch += 1
      pollSeq += 1
      clearPrompt()
    }
  }

  async function initAuth() {
    const seedEpoch = panelEpoch
    try {
      const evApi = window.__TAURI__ && window.__TAURI__.event
      if (evApi && typeof evApi.listen === 'function') {
        await evApi.listen('meshharbor:auth-changed', (ev) => {
          authEventSeen = true
          applyAuthPayload(ev, { seed: false })
        })
      }
    } catch (_) {
      /* event API unavailable */
    }
    try {
      const snap = await invoke('cmd_account_state')
      if (seedEpoch !== panelEpoch || authEventSeen) return
      applyAuthPayload(snap, { seed: true })
    } catch (_) {
      /* account state command unavailable */
    }
  }

  function render(pc, opts) {
    const isNewPrompt = active !== pc.session_id
    active = pc.session_id
    currentPrompt = pc
    if (isNewPrompt) lastError = null
    const kind = KIND_KEYS[pc.kind] || KIND_KEYS.rc
    $('p-title').textContent = t(kind.titleKey, null, kind.titleFallback)
    $('p-verb').textContent = t(kind.verbKey, null, kind.verbFallback)
    $('p-who').textContent = pc.controller_name || t('consent.whoFallback', null, 'A remote operator')

    const org = (pc.org || '').trim()
    $('p-org').textContent = org
    $('p-org-row').hidden = org === ''

    const detail = (pc.detail || '').trim()
    $('p-detail').textContent = detail
    $('p-detail-row').hidden = detail === ''

    // Only remote control carries a permission set. "Permissions: —" above an
    // exec prompt reads as "nothing needed", which is the opposite of true for
    // a command running as the daemon identity.
    $('p-perms').textContent = pc.permissions || ''
    $('p-perms-row').hidden = !pc.permissions

    // A deadline from the daemon beats a timer started here: re-reading the
    // list must not restart the countdown, and this window can be created
    // partway through a prompt's life.
    expiresAt = typeof pc.expires_at_ms === 'number' && pc.expires_at_ms > 0 ? pc.expires_at_ms : 0
    paintCountdown()
    setActionButtons(true, busy)
    if (isNewPrompt && !(opts && opts.preserveFocus)) {
      const denyBtn = $('p-deny')
      if (denyBtn && typeof denyBtn.focus === 'function') denyBtn.focus()
    }
  }

  function paintCountdown() {
    const el = $('p-countdown')
    if (!el) return
    if (lastError) {
      el.textContent = formatPanelGuiError(lastError)
      return
    }
    if (!expiresAt) {
      el.textContent = ''
      return
    }
    const left = Math.max(0, Math.round((expiresAt - Date.now()) / 1000))
    // m:ss above a minute — the plain-prompt window is 5 min (FR-34), and
    // "Expires in 287s" reads worse than "Expires in 4:47".
    const pretty = left >= 60 ? `${Math.floor(left / 60)}:${String(left % 60).padStart(2, '0')}` : `${left}s`
    el.textContent =
      left > 0
        ? t('consent.expiresIn', { time: pretty }, `Expires in ${pretty}`)
        : t('consent.expired', null, 'Expired')
  }

  async function decide(approve) {
    if (!active || busy || isBlockedAuthMode(authMode)) return
    const session = active
    const reqEpoch = panelEpoch
    busy = true
    lastError = null
    setActionButtons(true, true)
    const cdEl = $('p-countdown')
    if (cdEl) {
      cdEl.textContent = approve
        ? t('consent.approving', null, 'Approving…')
        : t('consent.denying', null, 'Denying…')
    }
    try {
      await invoke(approve ? 'cmd_consent_approve' : 'cmd_consent_deny', { session })
      if (reqEpoch !== panelEpoch) return
      clearPrompt()
    } catch (e) {
      if (reqEpoch !== panelEpoch) return
      lastError = e
      if (cdEl) cdEl.textContent = formatPanelGuiError(e)
    } finally {
      if (reqEpoch === panelEpoch) {
        busy = false
        if (active) setActionButtons(true, false)
      }
    }
  }

  async function poll() {
    if (isBlockedAuthMode(authMode)) {
      clearPrompt()
      return
    }
    const mySeq = ++pollSeq
    const reqEpoch = panelEpoch
    let pending = []
    try {
      pending = await invoke('cmd_get_pending_consents')
    } catch (_) {
      if (mySeq !== pollSeq || reqEpoch !== panelEpoch) return
      clearPrompt()
      return
    }
    if (mySeq !== pollSeq || reqEpoch !== panelEpoch || isBlockedAuthMode(authMode) || isDocHidden()) return
    // FR-27 — skip anything the DAEMON is already showing natively. The marker
    // is written either way (it is also what `mh consent --list` reads),
    // so without this filter a Windows/X11/macOS host would get two Approve
    // buttons for one decision — which is how someone approves the wrong
    // thing. Absent `surface` = a pre-FR-27 daemon, where nothing was native.
    if (Array.isArray(pending)) pending = pending.filter((p) => p && p.surface !== 'native')
    if (!Array.isArray(pending) || pending.length === 0) {
      clearPrompt()
      return
    }
    // Keep showing the current one while it is still pending; otherwise take
    // the first outstanding request (it may have been resolved elsewhere).
    if (!active || !pending.some((p) => p.session_id === active)) render(pending[0])
  }

  $('p-approve').addEventListener('click', () => decide(true))
  $('p-deny').addEventListener('click', () => decide(false))
  // Escape denies. A prompt you cannot dismiss with the obvious key is a
  // prompt people learn to click through.
  window.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') decide(false)
  })
  document.addEventListener('meshharbor:lang', () => {
    if (isBlockedAuthMode(authMode)) {
      clearPrompt()
      return
    }
    if (currentPrompt) render(currentPrompt, { preserveFocus: true })
    else paintCountdown()
  })

  const isDocHidden = () =>
    typeof document !== 'undefined' && (document.hidden === true || document.visibilityState === 'hidden')

  let panelPollTimer = null
  let panelCountdownTimer = null
  function stopPanelTimers() {
    if (panelPollTimer !== null) {
      clearInterval(panelPollTimer)
      panelPollTimer = null
    }
    if (panelCountdownTimer !== null) {
      clearInterval(panelCountdownTimer)
      panelCountdownTimer = null
    }
  }
  function startPanelTimers() {
    if (isDocHidden()) return
    if (panelPollTimer === null) {
      panelPollTimer = setInterval(() => {
        if (!isDocHidden()) void poll()
      }, 750)
    }
    if (panelCountdownTimer === null) {
      panelCountdownTimer = setInterval(() => {
        if (!isDocHidden()) paintCountdown()
      }, 1000)
    }
  }

  clearPrompt()
  void initAppearance()
  void initAuth()
  document.addEventListener('visibilitychange', () => {
    if (isDocHidden()) {
      stopPanelTimers()
      pollSeq += 1
      clearPrompt()
    } else {
      startPanelTimers()
      void poll()
      paintCountdown()
    }
  })
  if (!isDocHidden()) {
    startPanelTimers()
    poll()
  }
})()
