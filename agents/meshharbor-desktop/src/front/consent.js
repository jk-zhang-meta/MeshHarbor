// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
// Phase 3 — remote-control consent popup.
//
// Polls the tray backend for `.pending` markers the agent drops when a remote
// session is awaiting a decision, renders an Approve/Deny modal, and writes the
// operator's choice through the existing cmd_consent_approve / cmd_consent_deny
// commands. Self-contained: it creates its own modal DOM (no dependency on the
// app shell) and overlays whichever view is active.
//
// The Rust-side watcher brings the window forward when a new marker appears;
// this loop does the rendering and the decision.
(function () {
  const invoke = (name, payload) => window.__TAURI__.core.invoke(name, payload || {})
  const t = (key, params, fallback) =>
    window.MeshHarborI18n ? window.MeshHarborI18n.t(key, params) : fallback

  let activeSession = null // session id currently shown in the modal
  let currentPrompt = null
  let busy = false // an approve/deny call is in flight
  let previouslyFocused = null

  function authEpochNow() {
    const mh = window.MeshHarbor
    return mh && typeof mh.get === 'function' ? (mh.get('authEpoch') || 0) : 0
  }

  function canPollConsents() {
    const mh = window.MeshHarbor
    if (!mh || typeof mh.appMode !== 'function') return true
    const mode = mh.appMode()
    return mode === 'signedIn' || mode === 'guest'
  }

  function makeEl(tag, opts) {
    const node = document.createElement(tag)
    if (!opts) return node
    if (opts.id) node.id = opts.id
    if (opts.className) node.className = opts.className
    if (opts.text != null) node.textContent = opts.text
    if (opts.hidden) node.hidden = true
    if (opts.attrs) {
      for (const [k, v] of Object.entries(opts.attrs)) node.setAttribute(k, v)
    }
    return node
  }

  function ensureModal() {
    let el = document.getElementById('consent-modal')
    if (el) return el
    el = makeEl('div', { id: 'consent-modal', hidden: true })

    const backdrop = makeEl('div', { className: 'consent-backdrop' })
    const card = makeEl('div', {
      className: 'consent-card',
      attrs: { role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': 'consent-title' },
    })

    const title = makeEl('h2', {
      id: 'consent-title',
      text: 'Remote control request',
      attrs: { 'data-i18n': 'consent.rc.title' },
    })

    const lead = makeEl('p', { className: 'consent-lead' })
    const who = makeEl('strong', { id: 'consent-who' })
    const verb = makeEl('span', {
      id: 'consent-verb',
      text: 'is requesting to control this device',
    })
    lead.append(who, document.createTextNode(' '), verb, document.createTextNode('.'))

    // Multi-org: on a device enrolled in more than one organization, WHO is
    // asking is only half the question — hidden when the daemon sends no org.
    const orgRow = makeEl('p', { id: 'consent-org-row', className: 'consent-org', hidden: true })
    const orgPrefix = makeEl('span', {
      text: 'On behalf of ',
      attrs: { 'data-i18n': 'consent.orgPrefix' },
    })
    const org = makeEl('strong', { id: 'consent-org' })
    orgRow.append(orgPrefix, org)

    // FR-27 — redacted detail rendered via textContent only.
    const detailRow = makeEl('p', { id: 'consent-detail-row', className: 'consent-detail', hidden: true })
    const detail = makeEl('span', { id: 'consent-detail', className: 'mono' })
    detailRow.append(detail)

    const permsRow = makeEl('p', { id: 'consent-perms-row', className: 'consent-perms' })
    const permsPrefix = makeEl('span', {
      text: 'Permissions: ',
      attrs: { 'data-i18n': 'consent.permsPrefix' },
    })
    const perms = makeEl('span', { id: 'consent-perms', className: 'mono' })
    permsRow.append(permsPrefix, perms)

    const actions = makeEl('div', { className: 'consent-actions' })
    const denyBtn = makeEl('button', {
      id: 'consent-deny',
      className: 'consent-btn consent-deny',
      text: 'Deny',
      attrs: { type: 'button', 'data-i18n': 'consent.deny' },
    })
    const approveBtn = makeEl('button', {
      id: 'consent-approve',
      className: 'consent-btn consent-approve',
      text: 'Approve',
      attrs: { type: 'button', 'data-i18n': 'consent.approve' },
    })
    actions.append(denyBtn, approveBtn)

    const hint = makeEl('p', { id: 'consent-hint', className: 'consent-hint muted small' })

    card.append(title, lead, orgRow, detailRow, permsRow, actions, hint)
    el.append(backdrop, card)
    document.body.appendChild(el)

    if (window.MeshHarborI18n) window.MeshHarborI18n.applyI18n(el)
    approveBtn.addEventListener('click', () => decide(true))
    denyBtn.addEventListener('click', () => decide(false))

    el.addEventListener('keydown', (ev) => {
      if (el.hidden) return
      if (ev.key === 'Escape') {
        ev.preventDefault()
        ev.stopPropagation()
        if (activeSession) {
          void decide(false)
        } else {
          hide()
        }
        return
      }
      if (ev.key === 'Tab') {
        const focusables = [denyBtn, approveBtn].filter((btn) => !btn.disabled && !btn.hidden)
        if (focusables.length === 0) return
        const first = focusables[0]
        const last = focusables[focusables.length - 1]
        const active = document.activeElement
        if (ev.shiftKey) {
          if (active === first || !card.contains(active)) {
            ev.preventDefault()
            last.focus()
          }
        } else if (active === last || !card.contains(active)) {
          ev.preventDefault()
          first.focus()
        }
      }
    })
    return el
  }

  async function decide(approve) {
    if (!activeSession || busy) return
    const session = activeSession
    const epoch = authEpochNow()
    busy = true
    const hint = document.getElementById('consent-hint')
    if (hint) {
      hint.textContent = approve
        ? t('consent.approving', null, 'Approving…')
        : t('consent.denying', null, 'Denying…')
    }
    try {
      await invoke(approve ? 'cmd_consent_approve' : 'cmd_consent_deny', { session })
      if (authEpochNow() !== epoch) return
      hide()
    } catch (e) {
      if (authEpochNow() !== epoch) return
      const mh = window.MeshHarbor
      const msg = mh && typeof mh.formatGuiError === 'function'
        ? mh.formatGuiError(e, approve ? 'consent_approve' : 'consent_deny')
        : t('common.failedPrefix', { err: e }, 'Failed: ' + e)
      if (hint) hint.textContent = msg
    } finally {
      busy = false
      if (isDocHidden()) {
        setConsentLease(false)
      }
    }
  }

  // FR-27 - the modal now serves THREE subsystems, and they are not the same
  // question. An `exec` prompt rendered as "wants to control this device"
  // would be a plain lie about a command that runs as SYSTEM/root, so the
  // title and the verb are driven by `kind`.
  //
  // An ABSENT kind means a pre-FR-27 daemon, which only ever wrote remote
  // control prompts - so the fallback is `rc`, not "unknown".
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
    record: {
      titleKey: 'consent.record.title',
      titleFallback: 'Screen recording request',
      verbKey: 'consent.record.verb',
      verbFallback: 'wants to record this screen',
    },
  }

  function show(pc) {
    const el = ensureModal()
    activeSession = pc.session_id
    currentPrompt = pc
    const kind = KIND_KEYS[pc.kind] || KIND_KEYS.rc
    document.getElementById('consent-title').textContent = t(kind.titleKey, null, kind.titleFallback)
    document.getElementById('consent-verb').textContent = t(kind.verbKey, null, kind.verbFallback)
    document.getElementById('consent-who').textContent =
      pc.controller_name || t('consent.whoFallback', null, 'A remote operator')
    const orgRow = document.getElementById('consent-org-row')
    if (orgRow) {
      const org = (pc.org || '').trim()
      document.getElementById('consent-org').textContent = org
      orgRow.hidden = org === ''
    }
    const detailRow = document.getElementById('consent-detail-row')
    if (detailRow) {
      const detail = (pc.detail || '').trim()
      document.getElementById('consent-detail').textContent = detail
      detailRow.hidden = detail === ''
    }
    // Only remote control carries a permission set; showing "Permissions: -"
    // above an exec prompt reads as "no permissions needed", which is the
    // opposite of true for a command running as the daemon identity.
    const permsRow = document.getElementById('consent-perms-row')
    if (permsRow) permsRow.hidden = !pc.permissions
    document.getElementById('consent-perms').textContent = pc.permissions || '—'
    document.getElementById('consent-hint').textContent = ''
    const wasHidden = el.hidden
    if (wasHidden) {
      previouslyFocused = document.activeElement instanceof HTMLElement ? document.activeElement : null
    }
    el.hidden = false
    if (!isDocHidden()) {
      setConsentLease(true)
    }
    if (wasHidden) {
      const denyBtn = document.getElementById('consent-deny')
      if (denyBtn && typeof denyBtn.focus === 'function') denyBtn.focus()
    }
  }

  function setConsentLease(active) {
    if (window.MeshHarbor && typeof window.MeshHarbor.setLifecycleLease === 'function') {
      window.MeshHarbor.setLifecycleLease('consent_fallback', Boolean(active))
    }
  }

  function hide() {
    const el = document.getElementById('consent-modal')
    if (el) el.hidden = true
    activeSession = null
    currentPrompt = null
    setConsentLease(false)
    const prev = previouslyFocused
    previouslyFocused = null
    if (prev && typeof prev.focus === 'function' && document.contains(prev)) {
      try {
        prev.focus()
      } catch (_) {}
    }
  }

  async function poll() {
    if (isDocHidden()) return
    if (!canPollConsents()) {
      if (activeSession && !busy) hide()
      return
    }
    const epoch = authEpochNow()
    const myVisGen = visGen
    let pending
    try {
      pending = await invoke('cmd_get_pending_consents')
    } catch (_) {
      return // backend not ready / dir absent — stay quiet
    }
    // P1-5: reject late poll responses from superseded visibility generations or hidden state.
    if (!canPollConsents() || authEpochNow() !== epoch || isDocHidden() || myVisGen !== visGen) return
    // FR-27 — skip anything the daemon already shows natively; see
    // panel-consent.js. Two Approve buttons for one decision is how someone
    // approves the wrong thing.
    if (Array.isArray(pending)) pending = pending.filter((p) => p.surface !== 'native')
    if (Array.isArray(pending) && pending.length > 0) {
      // Keep showing the current one if it's still pending; otherwise show the
      // first outstanding request (an operator may have resolved one elsewhere).
      if (!activeSession || !pending.some((p) => p.session_id === activeSession)) {
        show(pending[0])
      } else {
        setConsentLease(true)
      }
    } else if (activeSession && !busy) {
      hide() // resolved (e.g. via CLI, or timed out) — dismiss the modal
    }
  }

  function wireShellHooks() {
    const mh = window.MeshHarbor
    if (!mh || typeof mh.on !== 'function') return
    mh.on('identityReset', () => {
      visGen += 1
      busy = false
      hide()
    })
    mh.on('auth', () => {
      if (!canPollConsents()) {
        if (!busy) hide()
      } else if (!isDocHidden()) {
        void poll()
      }
    })
  }

  document.addEventListener('meshharbor:lang', () => {
    if (currentPrompt && canPollConsents() && !isDocHidden()) show(currentPrompt)
  })
  document.addEventListener('meshharbor:consent-fallback', () => {
    if (canPollConsents() && !isDocHidden()) void poll()
  })

  if (window.MeshHarbor && typeof window.MeshHarbor.on === 'function') {
    wireShellHooks()
  } else {
    document.addEventListener('DOMContentLoaded', wireShellHooks)
  }

  const isDocHidden = () =>
    typeof document !== 'undefined' && (document.hidden === true || document.visibilityState === 'hidden')

  let visGen = 0
  let consentPollTimer = null
  function stopConsentPoll() {
    if (consentPollTimer !== null) {
      clearInterval(consentPollTimer)
      consentPollTimer = null
    }
  }
  function startConsentPoll() {
    if (isDocHidden() || consentPollTimer !== null) return
    consentPollTimer = setInterval(() => {
      if (!isDocHidden()) void poll()
    }, 1500)
  }

  // Rust's consent_watch_loop monitors prompts while the window is hidden in the tray
  // and surfaces the dedicated consent panel (holding its own authoritative native
  // ConsentFallback lease when falling back). Release the JS display lease on hide
  // and reconcile active consent immediately on resume (P1-5).
  document.addEventListener('visibilitychange', () => {
    visGen += 1
    if (isDocHidden()) {
      stopConsentPoll()
      if (!busy) {
        hide()
      } else {
        setConsentLease(false)
      }
    } else {
      startConsentPoll()
      if (canPollConsents()) void poll()
    }
  })
  if (!isDocHidden()) {
    startConsentPoll()
    if (canPollConsents()) void poll()
  }
})()
