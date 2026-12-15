// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
/*
 * FR-27 — the session banner's logic.
 *
 * Reads live remote-control sessions from the daemon and offers a Disconnect
 * that takes the SAME teardown path as the native Windows overlay's button
 * (LocalAPI RcDisconnect -> the signalling loop's kill channel), rather than a
 * second, subtly different way to end a session.
 *
 * Every daemon-supplied string goes in with textContent: controller names come
 * from another machine.
 */
;(function () {
  const invoke = (name, payload) => window.__TAURI__.core.invoke(name, payload || {})
  const $ = (id) => document.getElementById(id)
  const t = (key, params, fallback) =>
    window.MeshHarborI18n ? window.MeshHarborI18n.t(key, params) : fallback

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

  let sessions = []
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

  function clearViewingUi() {
    sessions = []
    busy = false
    lastError = null
    const whoEl = $('v-who')
    if (whoEl) whoEl.textContent = t('viewing.idle', null, 'Being viewed')
    const subEl = $('v-sub')
    if (subEl) subEl.textContent = ''
    const recBtn = $('v-rec-stop')
    if (recBtn) {
      recBtn.hidden = true
      recBtn.disabled = false
      recBtn.textContent = t('viewing.stopRecording', null, 'Stop recording')
    }
    const stopBtn = $('v-stop')
    if (stopBtn) {
      stopBtn.hidden = true
      stopBtn.disabled = false
      stopBtn.textContent = t('viewing.disconnect', null, 'Disconnect')
    }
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
        clearViewingUi()
      }
      return
    }

    if (blocked || epochChanged || modeChanged || keyChanged || profileChanged) {
      panelEpoch += 1
      pollSeq += 1
      clearViewingUi()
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

  function ago(startedAtMs) {
    if (!startedAtMs) return ''
    const secs = Math.max(0, Math.round((Date.now() - startedAtMs) / 1000))
    if (secs < 60) return t('time.shortSecs', { n: secs }, `${secs}s`)
    const mins = Math.round(secs / 60)
    return mins < 60
      ? t('time.shortMins', { n: mins }, `${mins} min`)
      : t('time.shortHours', { n: Math.round(mins / 60) }, `${Math.round(mins / 60)} h`)
  }

  function paint() {
    if (isBlockedAuthMode(authMode) || sessions.length === 0) {
      clearViewingUi()
      return
    }
    // FR-85 P3b — a controller RECORDING outranks one merely watching: it is
    // the first thing said, and the only way to stop it without ending the
    // session sits right here.
    const recorder = sessions.find((s) => s.recording)
    const first = recorder || sessions[0]
    const extra = sessions.length - 1
    const who = first.controller_name || t('viewing.whoFallback', null, 'a remote operator')
    const baseText = recorder
      ? t('viewing.recordingFor', { who }, `Recording your screen for ${who}`)
      : t('viewing.by', { who }, `Being viewed by ${who}`)
    $('v-who').textContent = baseText + (extra > 0 ? ` +${extra}` : '')
    const recBtn = $('v-rec-stop')
    if (recBtn) {
      recBtn.hidden = !recorder
      recBtn.disabled = busy
    }
    // FR-85 P3b-3 — a recording whose session dropped goes on for up to a
    // minute while its controller reconnects. Say so, and keep only its Stop:
    // there is no session left to disconnect.
    const stopBtn = $('v-stop')
    if (stopBtn) {
      const hasDisconnectable = sessions.some((s) => s && s.session_id && !s.reconnecting)
      stopBtn.hidden = !hasDisconnectable
      stopBtn.disabled = busy || !hasDisconnectable
    }
    if (lastError) {
      $('v-sub').textContent = formatPanelGuiError(lastError)
      return
    }
    if (first.reconnecting) {
      $('v-sub').textContent = t(
        'viewing.reconnecting',
        null,
        'reconnecting · it stops in a minute unless they come back',
      )
      return
    }

    // The GRANT matters as much as the name: "watching" and "typing on this
    // machine" are different things to be told about.
    const perms = (first.permissions || '').toUpperCase()
    const typing = perms.includes('INPUT')
    const bits = [
      typing
        ? t('viewing.input', null, 'keyboard + mouse')
        : t('viewing.viewOnly', null, 'view only'),
    ]
    if (first.org) bits.push(first.org)
    const age = ago(first.started_at_ms)
    if (age) bits.push(age)
    $('v-sub').textContent = bits.join(' · ')
  }

  async function poll() {
    if (isBlockedAuthMode(authMode)) {
      clearViewingUi()
      return
    }
    const mySeq = ++pollSeq
    const reqEpoch = panelEpoch
    try {
      const next = await invoke('cmd_rc_sessions')
      if (mySeq !== pollSeq || reqEpoch !== panelEpoch || isBlockedAuthMode(authMode) || isDocHidden()) return
      sessions = Array.isArray(next) ? next : []
    } catch (_) {
      if (mySeq !== pollSeq || reqEpoch !== panelEpoch) return
      clearViewingUi()
      return
    }
    paint()
  }

  // FR-85 P3b — stop the RECORDING, keep the session: the file is kept, and
  // the controller is told the host stopped it (`host_stopped`).
  $('v-rec-stop').addEventListener('click', async () => {
    if (busy || isBlockedAuthMode(authMode)) return
    const reqEpoch = panelEpoch
    busy = true
    lastError = null
    const btn = $('v-rec-stop')
    btn.disabled = true
    btn.textContent = t('viewing.stopping', null, 'Stopping…')
    try {
      await invoke('cmd_record_stop')
      if (reqEpoch !== panelEpoch) return
    } catch (e) {
      if (reqEpoch !== panelEpoch) return
      lastError = e
      const subEl = $('v-sub')
      if (subEl) subEl.textContent = formatPanelGuiError(e)
    } finally {
      if (reqEpoch === panelEpoch) {
        busy = false
        btn.disabled = false
        btn.textContent = t('viewing.stopRecording', null, 'Stop recording')
      }
    }
  })

  $('v-stop').addEventListener('click', async () => {
    if (busy || isBlockedAuthMode(authMode) || sessions.length === 0) return
    const targets = sessions.filter((s) => s && s.session_id && !s.reconnecting)
    if (targets.length === 0) return
    const reqEpoch = panelEpoch
    busy = true
    lastError = null
    const btn = $('v-stop')
    btn.disabled = true
    btn.textContent = t('viewing.stopping', null, 'Stopping…')
    let ok = false
    try {
      // Disconnect EVERY live session, not just the first. The button says
      // "Disconnect" next to "being viewed by X +2"; ending one of three and
      // leaving the strip up would read as a failure.
      for (const s of targets) {
        if (reqEpoch !== panelEpoch || isBlockedAuthMode(authMode)) return
        await invoke('cmd_rc_disconnect', { session: s.session_id })
      }
      if (reqEpoch !== panelEpoch) return
      ok = true
    } catch (e) {
      if (reqEpoch !== panelEpoch) return
      lastError = e
      const subEl = $('v-sub')
      if (subEl) subEl.textContent = formatPanelGuiError(e)
    } finally {
      if (reqEpoch === panelEpoch) {
        busy = false
        btn.disabled = false
        btn.textContent = t('viewing.disconnect', null, 'Disconnect')
        if (ok && !isBlockedAuthMode(authMode)) void poll()
      }
    }
  })

  document.addEventListener('meshharbor:lang', paint)

  const isDocHidden = () =>
    typeof document !== 'undefined' && (document.hidden === true || document.visibilityState === 'hidden')

  let viewingPollTimer = null
  function stopViewingPoll() {
    if (viewingPollTimer !== null) {
      clearInterval(viewingPollTimer)
      viewingPollTimer = null
    }
  }
  function startViewingPoll() {
    if (isDocHidden() || viewingPollTimer !== null) return
    viewingPollTimer = setInterval(() => {
      if (!isDocHidden()) void poll()
    }, 1000)
  }

  clearViewingUi()
  void initAppearance()
  void initAuth()
  document.addEventListener('visibilitychange', () => {
    if (isDocHidden()) {
      stopViewingPoll()
      pollSeq += 1
      clearViewingUi()
    } else {
      startViewingPoll()
      void poll()
    }
  })
  if (!isDocHidden()) {
    startViewingPoll()
    poll()
  }
})()
