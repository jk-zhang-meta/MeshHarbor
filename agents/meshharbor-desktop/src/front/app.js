// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
/*
 * App shell: unified auth state machine + shared helpers + central pollers +
 * hash router + native sidebar account footer.
 *
 * No bundler — Tauri 2 serves these files directly (frontendDist points
 * at this folder). Pure ES2020. `window.__TAURI__.core.invoke` is
 * exposed because tauri.conf.json has `withGlobalTauri: true`.
 *
 * Views are sections of index.html (`#view-<name>`), one visible at a
 * time. Routes are `#/overview`, `#/devices`, `#/gpu`, `#/account`,
 * `#/tunnels`, `#/recordings`, `#/settings`, `#/onboarding`, `#/welcome`;
 * tray.rs navigates by evaluating `location.hash`. FR-84 D6: the view the
 * app was LAUNCHED on (`--view=`, `--first-run`, a first run's Welcome)
 * comes from `cmd_launch_intent`, read once before the first route is
 * applied — an eval from Rust during setup can run before this page exists
 * and be lost.
 *
 * Central auth & status sources:
 *   - `meshharbor:auth-changed` + `cmd_account_state` → authoritative auth state
 *   - `cmd_status` every 10 s      → store key `status` (fallback when auth IPC absent)
 *   - `cmd_device_view` every 2 s  → store key `deviceView`
 * View files subscribe via `MeshHarbor.on(key, cb)` (`status`, `deviceView`,
 * `auth`, `identityReset`) and re-render; per-view data stays in the view file,
 * gated on visibility and personal authorization.
 */
window.MeshHarbor = (function () {
  'use strict';

  const invoke = (name, payload) => window.__TAURI__.core.invoke(name, payload || {});

  function $(id) { return document.getElementById(id); }
  function show(el) { if (el) el.hidden = false; }
  function hide(el) { if (el) el.hidden = true; }
  function setText(id, text) {
    const el = $(id);
    if (el) el.textContent = text;
  }

  function normalizeOpId(raw) {
    if (typeof raw === 'number') {
      return Number.isSafeInteger(raw) && raw > 0 ? raw : null;
    }
    if (typeof raw === 'string') {
      const trimmed = raw.trim();
      if (/^[1-9]\d*$/.test(trimmed)) {
        const parsed = Number(trimmed);
        return Number.isSafeInteger(parsed) && parsed > 0 ? parsed : null;
      }
    }
    return null;
  }

  /* ── formatting helpers ─────────────────────────────────────────── */

  function fmtBytes(n) {
    if (n == null) return '—';
    let v = Number(n);
    if (!Number.isFinite(v)) return '—';
    const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
    let u = 0;
    while (v >= 1024 && u < units.length - 1) { v /= 1024; u += 1; }
    return (u === 0 ? String(v) : v.toFixed(1)) + ' ' + units[u];
  }

  function t(key, params, fallback) {
    return window.MeshHarborI18n ? window.MeshHarborI18n.t(key, params) : fallback;
  }

  // Relative age from an epoch-ms timestamp ("12s ago" / "5m ago" / …).
  function fmtRelative(epochMs) {
    if (epochMs == null) return '—';
    const delta = Math.max(0, Date.now() - Number(epochMs));
    const s = Math.round(delta / 1000);
    if (s < 5) return t('time.now', null, 'now');
    if (s < 60) return t('time.secsAgo', { n: s }, s + 's ago');
    const m = Math.round(s / 60);
    if (m < 60) return t('time.minsAgo', { n: m }, m + 'm ago');
    const h = Math.round(m / 60);
    if (h < 48) return t('time.hoursAgo', { n: h }, h + 'h ago');
    const d = Math.round(h / 24);
    return t('time.daysAgo', { n: d }, d + 'd ago');
  }

  /* ── unified auth store + pollers ───────────────────────────────── */

  const VIEWS = ['overview', 'devices', 'gpu', 'account', 'tunnels', 'recordings', 'settings', 'onboarding', 'welcome'];
  const PROTECTED_VIEWS = new Set(['devices', 'gpu', 'account', 'tunnels']);

  const state = {
    status: null,
    deviceView: null,
    accountState: null,
    authEpoch: 0,
    identityKey: null,
  };
  const listeners = {
    status: [],
    deviceView: [],
    auth: [],
    identityReset: [],
  };

  let lastAuthEpoch = -1;
  let lastAuthRevision = -1;
  let freshSeq = 0;
  let authFreshSeq = 0;
  let statusFreshSeq = 0;
  let prevSignedIn = null;
  let prevAuthEpoch = null;
  let prevIdentityKey = null;
  // Fallback identity tracking when backend/harness does not implement cmd_account_state.
  let prevFallbackSignedIn = null;
  let prevFallbackIdentityKey = null;

  function on(key, cb) {
    if (!listeners[key]) listeners[key] = [];
    listeners[key].push(cb);
    if (key === 'identityReset') return;
    const current = key === 'auth' ? state.accountState : state[key];
    if (current !== null && current !== undefined) {
      try { cb(current); } catch (e) { console.error(e); }
    }
  }

  function emit(key, value) {
    if (key === 'auth') state.accountState = value;
    else if (key !== 'identityReset') state[key] = value;
    for (const cb of listeners[key] || []) {
      try { cb(value); } catch (e) { console.error('view render failed', e); }
    }
  }

  const REAUTH_ATTENTION_REASONS = new Set([
    'auth_rejected',
    'revoked',
    're_enroll',
    'token_expired',
    'token_rejected',
  ]);

  function isStatusReauthRequired(st) {
    if (!st || typeof st !== 'object') return false;
    const reason =
      typeof st.attention_reason === 'string' ? st.attention_reason.trim().toLowerCase() : '';
    return REAUTH_ATTENTION_REASONS.has(reason);
  }

  function isPersonalSignedIn(s, dv, auth) {
    const a = auth !== undefined ? auth : state.accountState;
    if (a && typeof a.signed_in === 'boolean') {
      return a.signed_in;
    }
    const st = s !== undefined ? s : state.status;
    if (st) {
      if (isStatusReauthRequired(st) && !st.has_invitations) {
        return false;
      }
      if (typeof st.personal_enrolled === 'boolean') return st.personal_enrolled;
      return Boolean(st.enrolled);
    }
    const view = dv !== undefined ? dv : state.deviceView;
    const node = view && view.status;
    if (node && typeof node.personal_enrolled === 'boolean') {
      return node.personal_enrolled;
    }
    return false;
  }

  function invitedOnlyFromStatus(st) {
    if (!st || typeof st !== 'object') return null;
    if (st.has_invitations === true) return true;
    if (typeof st.invitations_count === 'number' && Number.isFinite(st.invitations_count)) {
      return st.invitations_count > 0;
    }
    if (st.has_invitations === false) return false;
    if (typeof st.personal_enrolled === 'boolean') {
      return Boolean(st.enrolled && !st.personal_enrolled);
    }
    return null;
  }

  function invitedOnlyFromAuth(a) {
    if (!a || typeof a !== 'object') return null;
    if (typeof a.invitations_count === 'number' && Number.isFinite(a.invitations_count)) {
      return a.invitations_count > 0;
    }
    const mode = a.mode || a.state || null;
    if (mode === 'invited_only' || mode === 'invitedOnly') return true;
    if (mode === 'standby' || mode === 'signed_out' || mode === 'signedOut') return false;
    if (a.status) return invitedOnlyFromStatus(a.status);
    return null;
  }

  function isInvitedOnly(s, dv, auth) {
    if (isPersonalSignedIn(s, dv, auth)) return false;
    if (s !== undefined && s !== null) {
      const fromExplicitStatus = invitedOnlyFromStatus(s);
      if (fromExplicitStatus !== null) return fromExplicitStatus;
    } else if (auth !== undefined && auth !== null) {
      const fromExplicitAuth = invitedOnlyFromAuth(auth);
      if (fromExplicitAuth !== null) return fromExplicitAuth;
    } else {
      // Always prefer whichever source (fresh status poll vs authoritative auth
      // snapshot) arrived most recently so Standby <-> Invited-only transitions
      // never stick on an older snapshot's embedded status.
      if (statusFreshSeq > authFreshSeq && state.status) {
        const fromFreshStatus = invitedOnlyFromStatus(state.status);
        if (fromFreshStatus !== null) return fromFreshStatus;
      }
      if (state.accountState) {
        const fromAuth = invitedOnlyFromAuth(state.accountState);
        if (fromAuth !== null) return fromAuth;
      }
      if (state.status) {
        const fromStatus = invitedOnlyFromStatus(state.status);
        if (fromStatus !== null) return fromStatus;
      }
    }
    const view = dv !== undefined ? dv : state.deviceView;
    const node = view && view.status;
    if (node) {
      if (Array.isArray(node.orgs) && node.orgs.some((o) => o && o.temporary)) {
        return true;
      }
      if (node.personal_enrolled === false && node.node_id) {
        return true;
      }
    }
    return false;
  }

  function isAuthResolved() {
    if (state.accountState !== null) {
      return state.accountState.phase !== 'checking';
    }
    return state.status !== null;
  }

  function normalizeAuthSnapshot(raw) {
    if (!raw || typeof raw !== 'object') return null;
    const revision = typeof raw.revision === 'number' && Number.isFinite(raw.revision)
      ? raw.revision
      : null;
    if (revision === null) return null;
    const authEpoch =
      typeof raw.identity_epoch === 'number' && Number.isFinite(raw.identity_epoch)
        ? raw.identity_epoch
        : typeof raw.identityEpoch === 'number' && Number.isFinite(raw.identityEpoch)
          ? raw.identityEpoch
          : typeof raw.auth_epoch === 'number' && Number.isFinite(raw.auth_epoch)
            ? raw.auth_epoch
            : typeof raw.authEpoch === 'number' && Number.isFinite(raw.authEpoch)
              ? raw.authEpoch
              : 0;
    const mode = raw.mode || raw.state || null;
    const signedIn =
      typeof raw.signed_in === 'boolean'
        ? raw.signed_in
        : raw.phase === 'reauthRequired'
          ? false
          : typeof raw.personal_enrolled === 'boolean'
            ? raw.personal_enrolled
            : mode === 'standby' || mode === 'invited_only' || mode === 'invitedOnly' || mode === 'signed_out'
              ? false
              : Boolean(raw.account);
    const rawKey =
      raw.identity_key !== undefined
        ? raw.identity_key
        : raw.identityKey !== undefined
          ? raw.identityKey
          : null;
    const account = signedIn && raw.account ? raw.account : null;
    const derivedKey =
      signedIn && !rawKey && account && account.server_url && account.tenant_id && account.agent_id
        ? account.server_url + '|' + account.tenant_id + '|' + account.agent_id
        : rawKey;
    const deviceId =
      (typeof raw.device_id === 'string' && raw.device_id) ||
      (account && account.agent_id) ||
      (raw.status && raw.status.agent_id) ||
      null;
    const serverUrl =
      (typeof raw.server_url === 'string' && raw.server_url) ||
      (account && typeof account.server_url === 'string' && account.server_url) ||
      (raw.status && typeof raw.status.server_url === 'string' && raw.status.server_url) ||
      null;
    const configGeneration =
      (typeof raw.config_generation === 'string' && raw.config_generation) ||
      (typeof raw.configGeneration === 'string' && raw.configGeneration) ||
      (raw.status && typeof raw.status.config_generation === 'string' && raw.status.config_generation) ||
      null;
    const invitationsCount =
      typeof raw.invitations_count === 'number' && Number.isFinite(raw.invitations_count)
        ? raw.invitations_count
        : null;
    const op = raw.operation || null;
    const pendingUserCode =
      (typeof raw.pending_user_code === 'string' && raw.pending_user_code) ||
      (op && typeof op.user_code === 'string' && op.user_code) ||
      null;
    const pendingVerificationUrl =
      (typeof raw.pending_verification_url === 'string' && raw.pending_verification_url) ||
      (op && typeof op.verification_url === 'string' && op.verification_url) ||
      (op && typeof op.url === 'string' && op.url) ||
      null;
    const pendingBrowserOpenFailed = Boolean(
      raw.pending_browser_open_failed ||
      (op && op.browser_open_failed),
    );
    return {
      ...raw,
      revision,
      auth_epoch: authEpoch,
      identity_epoch: authEpoch,
      phase: raw.phase || 'ready',
      operation: op,
      signed_in: signedIn,
      personal_enrolled: signedIn,
      account,
      device_id: deviceId,
      server_url: serverUrl,
      config_generation: configGeneration,
      invitations_count: invitationsCount,
      status: raw.status || null,
      identity_key: signedIn ? (derivedKey || null) : null,
      pending_user_code: pendingUserCode,
      pending_verification_url: pendingVerificationUrl,
      pending_browser_open_failed: pendingBrowserOpenFailed,
      reload_pending: Boolean(raw.reload_pending),
    };
  }

  function applyAuthSnapshot(raw, opts) {
    const snap = normalizeAuthSnapshot(raw);
    if (!snap) return false;
    const force = Boolean(opts && opts.force);
    // Monotonic (identity_epoch, revision) guard: discard out-of-order or duplicate snapshots.
    if (!force && lastAuthEpoch !== -1) {
      if (snap.auth_epoch < lastAuthEpoch) return false;
      if (snap.auth_epoch === lastAuthEpoch && snap.revision <= lastAuthRevision) return false;
    }

    const hadPrevious = prevSignedIn !== null;
    const lostSignedIn = prevSignedIn === true && !snap.signed_in;
    const epochChanged = prevAuthEpoch !== null && snap.auth_epoch !== prevAuthEpoch;
    const keyChanged = prevIdentityKey !== null && snap.identity_key !== prevIdentityKey;
    const shouldReset = hadPrevious && (lostSignedIn || epochChanged || keyChanged);

    lastAuthEpoch = snap.auth_epoch;
    lastAuthRevision = snap.revision;
    authFreshSeq = ++freshSeq;
    state.accountState = snap;
    state.authEpoch = snap.auth_epoch;
    state.identityKey = snap.identity_key;
    if (snap.status) {
      state.status = snap.status;
      statusFreshSeq = authFreshSeq;
    } else if (state.status && (snap.invitations_count !== null || snap.mode || snap.state)) {
      const hasInv =
        snap.invitations_count !== null
          ? snap.invitations_count > 0
          : snap.mode === 'invited_only' || snap.state === 'invited_only'
            ? true
            : snap.mode === 'standby' || snap.state === 'standby'
              ? false
              : Boolean(state.status.has_invitations);
      state.status = {
        ...state.status,
        personal_enrolled: snap.signed_in,
        has_invitations: hasInv,
        enrolled: snap.signed_in || hasInv,
      };
      statusFreshSeq = authFreshSeq;
    }
    const hasEmbeddedDv = Object.prototype.hasOwnProperty.call(raw, 'deviceView');
    if (hasEmbeddedDv) {
      state.deviceView = raw.deviceView || null;
    } else if (shouldReset) {
      // Drop prior identity's peer/org view immediately so nothing from the old
      // account is ever painted into the new identity or signed-out UI.
      state.deviceView = null;
    }

    // Sync shared pending browser-approval state (e.g. tray-initiated sign-in / switch).
    const snapOpId =
      normalizeOpId(snap.operation && snap.operation.op_id) ??
      normalizeOpId(snap.operation && snap.operation.id) ??
      normalizeOpId(snap.pending_op_id);
    if (snapOpId !== null && activeSwitchOpId !== null && snapOpId !== activeSwitchOpId) {
      switchSeq += 1;
      activeSwitchOpId = null;
      localSwitchApproval = null;
      switchInFlight = false;
    }
    if (
      snap.pending_user_code ||
      snap.pending_verification_url ||
      (snap.operation && snap.operation.stage === 'awaiting_browser')
    ) {
      snapshotPendingApproval = {
        opId: snapOpId,
        kind: (snap.operation && snap.operation.kind) || (snap.signed_in ? 'switch' : 'sign_in'),
        userCode: snap.pending_user_code || '',
        verificationUrl: snap.pending_verification_url || '',
        browserOpenFailed: Boolean(snap.pending_browser_open_failed),
      };
    } else {
      snapshotPendingApproval = null;
    }

    if (snap.reload_pending) {
      if (snap.signed_in) {
        setSidebarNotice(
          'sb.account.reloadPending',
          null,
          'Configuration updated; background service is finishing reload…',
        );
      } else {
        setSidebarNotice(
          'sb.signout.reloadPending',
          null,
          'Signed out. Personal access is closed; background service is finishing reload…',
        );
      }
    } else if (sidebarNoticeState && RELOAD_PENDING_NOTICE_KEYS.has(sidebarNoticeState.key)) {
      clearSidebarNotice();
    }

    prevSignedIn = snap.signed_in;
    prevAuthEpoch = snap.auth_epoch;
    prevIdentityKey = snap.identity_key;

    // Synchronously wipe every view's caches, timers, and DOM BEFORE rendering
    // the new snapshot.
    if (shouldReset) {
      closeAccountMenu();
      closeSignOutDialog();
      clearSidebarError();
      if (!snap.operation || snap.operation.kind !== 'switch' || (activeSwitchOpId !== null && snapOpId !== null && snapOpId !== activeSwitchOpId)) {
        switchSeq += 1;
        activeSwitchOpId = null;
        localSwitchApproval = null;
        switchInFlight = false;
      }
      emit('identityReset', {
        authEpoch: snap.auth_epoch,
        identityEpoch: snap.auth_epoch,
        identityKey: snap.identity_key,
        signedIn: snap.signed_in,
        reason: lostSignedIn ? 'sign_out' : 'account_switch',
      });
    } else if (!snap.signed_in && !signOutBusy) {
      closeSignOutDialog();
    } else if (
      !signOutBusy &&
      ((signOutExpectedGeneration && snap.config_generation && snap.config_generation !== signOutExpectedGeneration) ||
        (signOutExpectedServerUrl && snap.server_url && snap.server_url !== signOutExpectedServerUrl) ||
        (signOutExpectedDeviceId && snap.device_id && snap.device_id !== signOutExpectedDeviceId))
    ) {
      closeSignOutDialog();
    }

    emit('auth', snap);
    if (state.status && (snap.status || snap.invitations_count !== null || snap.mode || snap.state)) {
      emit('status', state.status);
    }
    if (hasEmbeddedDv && state.deviceView !== null) {
      emit('deviceView', state.deviceView);
    }

    paintChrome();

    // Immediate redirect if user was on a personal-only surface when signed out.
    if (!snap.signed_in && PROTECTED_VIEWS.has(currentView())) {
      navigate('overview');
    }

    if ((shouldReset || (!hadPrevious && state.deviceView === null)) && !hasEmbeddedDv) {
      void pollDeviceView();
    }
    return true;
  }

  async function refreshAccountState() {
    try {
      const snap = await invoke('cmd_account_state');
      if (snap && typeof snap === 'object' && typeof snap.revision === 'number') {
        applyAuthSnapshot(snap);
        return state.accountState;
      }
    } catch (e) {
      console.debug('cmd_account_state unavailable, falling back to cmd_status', e);
    }
    return null;
  }

  async function pollStatus() {
    const epochBefore = state.authEpoch;
    const authSeqBefore = authFreshSeq;
    try {
      const s = await invoke('cmd_status');
      if (!s) return;
      // Never let a stale status poll from a prior epoch/snapshot overwrite fresh auth state.
      if (state.accountState !== null && (state.authEpoch !== epochBefore || authFreshSeq !== authSeqBefore)) {
        return;
      }

      // Fallback identity reset detection when cmd_account_state is not used.
      if (state.accountState === null) {
        const signedIn =
          isStatusReauthRequired(s) && !s.has_invitations
            ? false
            : typeof s.personal_enrolled === 'boolean'
              ? s.personal_enrolled
              : Boolean(s.enrolled);
        const idKey = signedIn
          ? [s.server_url || '', s.tenant_id || '', s.agent_id || ''].join('|')
          : null;
        const hadPrev = prevFallbackSignedIn !== null;
        const lostSignedIn = prevFallbackSignedIn === true && !signedIn;
        const keyChanged =
          prevFallbackIdentityKey !== null &&
          idKey !== null &&
          idKey !== prevFallbackIdentityKey;
        const shouldReset = hadPrev && (lostSignedIn || keyChanged);
        state.identityKey = idKey;
        prevFallbackSignedIn = signedIn;
        prevFallbackIdentityKey = idKey;
        if (shouldReset) {
          state.authEpoch += 1;
          state.status = s;
          closeAccountMenu();
          closeSignOutDialog();
          emit('identityReset', {
            authEpoch: state.authEpoch,
            identityEpoch: state.authEpoch,
            identityKey: idKey,
            signedIn,
            reason: lostSignedIn ? 'sign_out' : 'account_switch',
          });
        }
      }

      statusFreshSeq = ++freshSeq;
      emit('status', s);
      if (isAuthResolved() && !isPersonalSignedIn() && PROTECTED_VIEWS.has(currentView())) {
        navigate('overview');
      }
    } catch (e) {
      console.error('cmd_status failed', e);
    }
  }

  async function pollDeviceView() {
    const epochBefore = state.authEpoch;
    try {
      const dv = await invoke('cmd_device_view');
      if (state.authEpoch !== epochBefore) return;
      emit('deviceView', dv);
    } catch (e) {
      console.error('cmd_device_view failed', e);
    }
  }

  /* ── router ─────────────────────────────────────────────────────── */

  // The pre-overhaul front was one page per file and tray.rs navigated by
  // filename hash; map those so any stale caller still lands somewhere sane.
  const LEGACY = {
    '#index.html': 'overview',
    '#enrollment.html': 'onboarding',
    '#settings.html': 'settings',
  };

  let lastAppliedHash = null;

  function currentView() {
    const h = window.location.hash;
    if (LEGACY[h]) return LEGACY[h];
    const m = /^#\/([a-z]+)(?:\?.*)?$/.exec(h);
    if (m && VIEWS.includes(m[1])) return m[1];
    return 'overview';
  }

  function currentQuery() {
    const h = window.location.hash || '';
    const qIdx = h.indexOf('?');
    return new URLSearchParams(qIdx >= 0 ? h.slice(qIdx + 1) : '');
  }

  function navigate(view, query) {
    if (!VIEWS.includes(view)) view = 'overview';
    if (PROTECTED_VIEWS.has(view) && isAuthResolved() && !isPersonalSignedIn()) {
      view = 'overview';
      query = '';
    }
    const qs = query ? '?' + query : '';
    const target = '#/' + view + qs;
    if (window.location.hash !== target) {
      window.location.hash = target;
    }
    applyRoute();
  }

  function applyRoute() {
    let view = currentView();
    if (PROTECTED_VIEWS.has(view) && isAuthResolved() && !isPersonalSignedIn()) {
      view = 'overview';
      const fallbackHash = '#/overview';
      if (window.location.hash !== fallbackHash) {
        if (window.history && typeof window.history.replaceState === 'function') {
          window.history.replaceState(null, '', fallbackHash);
        } else {
          window.location.hash = fallbackHash;
        }
      }
    }
    lastAppliedHash = window.location.hash;
    for (const v of VIEWS) {
      const section = $('view-' + v);
      if (section) section.hidden = v !== view;
    }
    document.querySelectorAll('#nav a[data-view]').forEach((a) => {
      a.classList.toggle('active', a.dataset.view === view);
    });
    // Views listen for this to kick an immediate refresh on entry.
    document.dispatchEvent(new CustomEvent('meshharbor:view', { detail: view }));
  }

  /* ── sidebar chrome: nav visibility + connection indicator ──────── */

  function paintConnIndicator() {
    const dot = $('conn-dot');
    const label = $('conn-label');
    if (!dot || !label) return;

    const auth = state.accountState;
    const s = state.status;
    const dv = state.deviceView;

    // Wait for initial auth/status resolution before flashing "Service offline".
    if ((auth === null && s === null) || (auth && auth.phase === 'checking')) {
      dot.className = 'dot dot-warn';
      label.textContent = t('conn.connecting', null, 'Connecting…');
      return;
    }

    if (
      (auth && auth.phase === 'reauthRequired') ||
      (auth === null && isStatusReauthRequired(s) && !s.has_invitations)
    ) {
      dot.className = 'dot dot-warn';
      label.textContent = t('conn.reauthRequired', null, 'Sign in again');
      return;
    }

    const signedIn = isPersonalSignedIn();
    const invitedOnly = isInvitedOnly();

    // State A: signed out, no active invitations → calm neutral indicator.
    if (!signedIn && !invitedOnly) {
      dot.className = 'dot dot-off';
      label.textContent = t('conn.notSignedIn', null, 'Not signed in');
      return;
    }

    // State B: signed out, invited-only → distinct invited status, never
    // indistinguishable from a personal account.
    if (invitedOnly) {
      if (dv === null) {
        dot.className = 'dot dot-warn';
        label.textContent = t('conn.inviteConnecting', null, 'Invite connecting…');
        return;
      }
      if (!dv.available) {
        dot.className = 'dot dot-off';
        label.textContent = t('conn.serviceOffline', null, 'Service offline');
        return;
      }
      const st = dv.status || {};
      const tempOrgConnected =
        Array.isArray(st.orgs) && st.orgs.some((o) => o && o.temporary && o.connected);
      if (tempOrgConnected || st.connected) {
        dot.className = 'dot dot-warn';
        label.textContent = t('conn.inviteActive', null, 'Invite active');
      } else {
        dot.className = 'dot dot-warn';
        label.textContent = t('conn.inviteConnecting', null, 'Invite connecting…');
      }
      return;
    }

    // State C / D: personally signed in.
    if (auth && auth.phase === 'applying') {
      dot.className = 'dot dot-warn';
      label.textContent = t('conn.applying', null, 'Updating account…');
      return;
    }
    if (dv === null) {
      dot.className = 'dot dot-warn';
      label.textContent = t('conn.connecting', null, 'Connecting…');
      return;
    }
    if (!dv.available) {
      dot.className = 'dot dot-off';
      label.textContent = t('conn.serviceOffline', null, 'Service offline');
      return;
    }
    const st = dv.status || {};
    const connected = Boolean(st.connected);
    const anyOrgConnected = Array.isArray(st.orgs) && st.orgs.some((o) => o && o.connected);
    const tempOrgConnected =
      Array.isArray(st.orgs) && st.orgs.some((o) => o && o.temporary && o.connected);
    if (connected) {
      dot.className = 'dot dot-on';
      label.textContent = t('conn.connected', null, 'Connected');
    } else if (tempOrgConnected) {
      dot.className = 'dot dot-warn';
      label.textContent = t('conn.inviteConnectedPrimaryOff', null, 'Invite active · account offline');
    } else if (anyOrgConnected) {
      dot.className = 'dot dot-warn';
      label.textContent = t('conn.partialConnected', null, 'Partially connected');
    } else if (isStatusReauthRequired(s)) {
      dot.className = 'dot dot-warn';
      label.textContent = t('conn.reauthRequired', null, 'Sign in again');
    } else {
      dot.className = 'dot dot-warn';
      label.textContent = t('conn.serverUnreachable', null, 'Server unreachable');
    }
  }

  function paintNavVisibility() {
    const signedIn = isPersonalSignedIn();
    for (const v of PROTECTED_VIEWS) {
      const link = document.querySelector('#nav a[data-view="' + v + '"]');
      if (link) link.hidden = !signedIn;
    }
    const onboardNav = document.querySelector('#nav a[data-view="onboarding"]');
    if (onboardNav) {
      onboardNav.classList.toggle('nav-onboard', !signedIn);
    }
  }

  /* ── native sidebar account footer & sign-out confirmation ──────── */

  const RELOAD_PENDING_NOTICE_KEYS = new Set([
    'sb.signout.reloadPending',
    'sb.account.reloadPending',
  ]);
  let switchSeq = 0;
  let activeSwitchOpId = null;
  let switchInFlight = false;
  let switchCancelPending = false;
  let localSwitchApproval = null;
  let snapshotPendingApproval = null;
  let copyFeedbackState = null;
  let sidebarErrorState = null;
  let sidebarNoticeState = null;
  let signOutBusy = false;
  let signOutInviteCount = 0;
  let signOutExpectedEpoch = null;
  let signOutExpectedDeviceId = null;
  let signOutExpectedServerUrl = null;
  let signOutExpectedGeneration = null;
  let signOutAccountLabel = null;
  let signOutErrorState = null;

  async function copyText(text) {
    if (!text) return false;
    try {
      if (typeof navigator !== 'undefined' && navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
        await navigator.clipboard.writeText(String(text));
        return true;
      }
    } catch (_) {
      return false;
    }
    return false;
  }

  function activePendingApproval() {
    return localSwitchApproval || snapshotPendingApproval || null;
  }

  function currentDeviceId() {
    const a = state.accountState;
    if (a) {
      if (a.device_id) return a.device_id;
      if (a.account && a.account.agent_id) return a.account.agent_id;
      if (a.status && a.status.agent_id) return a.status.agent_id;
    }
    if (state.status && state.status.agent_id) return state.status.agent_id;
    return null;
  }

  function currentServerUrl() {
    const a = state.accountState;
    if (a) {
      if (a.server_url) return a.server_url;
      if (a.account && a.account.server_url) return a.account.server_url;
      if (a.status && a.status.server_url) return a.status.server_url;
    }
    if (state.status && state.status.server_url) return state.status.server_url;
    return null;
  }

  function currentConfigGeneration() {
    const a = state.accountState;
    if (a) {
      if (typeof a.config_generation === 'string' && a.config_generation) return a.config_generation;
      if (a.status && typeof a.status.config_generation === 'string' && a.status.config_generation) {
        return a.status.config_generation;
      }
    }
    if (state.status && typeof state.status.config_generation === 'string' && state.status.config_generation) {
      return state.status.config_generation;
    }
    return null;
  }

  function accountDisplayLabel() {
    const a = state.accountState && state.accountState.account;
    if (a && a.email && String(a.email).trim()) return String(a.email).trim();
    const s = state.status;
    if (s && s.device_name && String(s.device_name).trim()) return String(s.device_name).trim();
    return t('sb.account.signedInFallback', null, 'Signed in');
  }

  function closeAccountMenu() {
    const menu = $('sb-account-menu');
    const btn = $('sb-account-btn');
    if (menu) menu.hidden = true;
    if (btn) btn.setAttribute('aria-expanded', 'false');
  }

  function paintSidebarError() {
    const el = $('sb-account-error');
    if (!el) return;
    if (!sidebarErrorState) {
      el.textContent = '';
      el.hidden = true;
      return;
    }
    el.textContent = sidebarErrorState.key
      ? t(sidebarErrorState.key, sidebarErrorState.params, sidebarErrorState.fallback)
      : sidebarErrorState.text || '';
    el.hidden = !el.textContent;
  }

  function setSidebarError(keyOrMsg, params, fallback) {
    if (!keyOrMsg) {
      sidebarErrorState = null;
    } else if (fallback !== undefined || params !== undefined) {
      sidebarErrorState = { key: keyOrMsg, params: params || null, fallback: fallback || keyOrMsg };
    } else {
      sidebarErrorState = { key: null, text: String(keyOrMsg) };
    }
    paintSidebarError();
  }

  function clearSidebarError() {
    sidebarErrorState = null;
    paintSidebarError();
  }

  function paintSidebarNotice() {
    const el = $('sb-account-notice');
    if (!el) return;
    if (!sidebarNoticeState) {
      el.textContent = '';
      el.hidden = true;
      return;
    }
    el.textContent = sidebarNoticeState.key
      ? t(sidebarNoticeState.key, sidebarNoticeState.params, sidebarNoticeState.fallback)
      : sidebarNoticeState.text || '';
    el.hidden = !el.textContent;
  }

  function setSidebarNotice(key, params, fallback) {
    if (!key) {
      sidebarNoticeState = null;
    } else {
      sidebarNoticeState = { key, params: params || null, fallback: fallback || key };
    }
    paintSidebarNotice();
  }

  function clearSidebarNotice() {
    sidebarNoticeState = null;
    paintSidebarNotice();
  }

  function paintSidebarProgress() {
    const box = $('sb-account-progress');
    const msg = $('sb-account-progress-text');
    const cancel = $('sb-switch-cancel');
    const manual = $('sb-approval-manual');
    const codeEl = $('sb-approval-code');
    const urlEl = $('sb-approval-url');
    const copyUrlBtn = $('sb-approval-copy-url');
    const copyCodeBtn = $('sb-approval-copy-code');
    const feedbackEl = $('sb-approval-copy-feedback');
    if (!box || !msg) return;

    const approval = activePendingApproval();
    if (!switchInFlight && !approval) {
      box.hidden = true;
      if (manual) manual.hidden = true;
      copyFeedbackState = null;
      if (feedbackEl) {
        feedbackEl.hidden = true;
        feedbackEl.textContent = '';
      }
      return;
    }

    box.hidden = false;
    const isSignIn = approval && approval.kind === 'sign_in';
    const code = (approval && approval.userCode) || '';
    const url = (approval && approval.verificationUrl) || '';
    const openFailed = Boolean(approval && approval.browserOpenFailed);

    if (openFailed) {
      msg.textContent = isSignIn
        ? t(
            'sb.account.signInBrowserOpenFailed',
            { code: code || '—' },
            'Could not open browser automatically. Open the link below to finish sign-in (' + (code || '—') + '):',
          )
        : t(
            'sb.account.switchBrowserOpenFailed',
            { code: code || '—' },
            'Could not open browser automatically. Open the link below and verify code ' + (code || '—') + ':',
          );
    } else if (code) {
      msg.textContent = isSignIn
        ? t('sb.account.signInWaiting', { code }, 'Approve sign-in in browser (' + code + ')…')
        : t('sb.account.switchWaiting', { code }, 'Approve in browser (' + code + ')…');
    } else {
      msg.textContent = t('sb.account.switching', null, 'Starting account switch…');
    }

    const showManual = Boolean(approval && (openFailed || url || code));
    if (manual) manual.hidden = !showManual;
    if (showManual) {
      if (codeEl) {
        codeEl.textContent = code;
        codeEl.hidden = !code;
      }
      if (copyCodeBtn) {
        copyCodeBtn.textContent = t('ob.login.copyCode', null, 'Copy code');
        copyCodeBtn.hidden = !code;
      }
      if (urlEl) {
        urlEl.textContent = url;
        urlEl.hidden = !url;
      }
      if (copyUrlBtn) {
        copyUrlBtn.textContent = t('ob.login.copyUrl', null, 'Copy link');
        copyUrlBtn.hidden = !url;
      }
      if (feedbackEl) {
        if (copyFeedbackState) {
          feedbackEl.textContent = t(copyFeedbackState.key, null, copyFeedbackState.fallback);
          feedbackEl.hidden = false;
        } else {
          feedbackEl.textContent = '';
          feedbackEl.hidden = true;
        }
      }
    }
    if (cancel) {
      const approval = activePendingApproval();
      const opId = normalizeOpId(approval && approval.opId) ?? normalizeOpId(activeSwitchOpId);
      cancel.textContent = t('common.cancel', null, 'Cancel');
      cancel.hidden = false;
      cancel.disabled = opId === null && !switchInFlight;
    }
  }

  function paintSidebarAccount() {
    const signInBtn = $('sb-signin-btn');
    const invitedBadge = $('sb-invited-badge');
    const wrap = $('sb-account-wrap');
    if (!signInBtn && !wrap) return;
    const signedIn = isPersonalSignedIn();
    const invitedOnly = isInvitedOnly();
    if (!signedIn) {
      if (signInBtn) {
        signInBtn.hidden = false;
        signInBtn.textContent = t('sb.account.signIn', null, 'Sign in…');
      }
      if (invitedBadge) {
        invitedBadge.hidden = !invitedOnly;
        invitedBadge.textContent = invitedOnly
          ? t('sb.account.temporaryAccessOnly', null, 'Temporary access only')
          : '';
      }
      if (wrap) wrap.hidden = true;
      closeAccountMenu();
      paintSidebarProgress();
      paintSidebarNotice();
      paintSidebarError();
      return;
    }
    if (signInBtn) signInBtn.hidden = true;
    if (invitedBadge) {
      invitedBadge.hidden = true;
      invitedBadge.textContent = '';
    }
    if (wrap) wrap.hidden = false;
    const label = accountDisplayLabel();
    const lblEl = $('sb-account-label');
    if (lblEl) lblEl.textContent = label;
    const menuEmail = $('sb-account-menu-email');
    if (menuEmail) {
      menuEmail.textContent = label;
      menuEmail.title = label;
    }
    const pill = $('sb-account-btn');
    if (pill) pill.title = label;
    const avatar = $('sb-account-avatar');
    if (avatar) {
      const ch = label.trim().charAt(0).toUpperCase();
      avatar.textContent = ch || 'U';
    }
    const switchBtn = $('sb-switch-btn');
    if (switchBtn) {
      switchBtn.textContent = t('sb.account.switch', null, 'Switch account…');
      switchBtn.disabled = switchInFlight || signOutBusy;
    }
    const signOutBtn = $('sb-signout-btn');
    if (signOutBtn) {
      signOutBtn.textContent = t('sb.account.signOut', null, 'Sign out…');
      signOutBtn.disabled = switchInFlight || signOutBusy;
    }
    paintSidebarProgress();
    paintSidebarNotice();
    paintSidebarError();
  }

  function paintSignOutModal() {
    const modal = $('sb-signout-modal');
    if (!modal || modal.hidden) return;
    const title = $('sb-signout-title');
    const acctEl = $('sb-signout-account');
    const body = $('sb-signout-body');
    const errEl = $('sb-signout-error');
    const confirmBtn = $('sb-signout-confirm');
    const manageBtn = $('sb-signout-manage-invites');
    const cancelBtn = $('sb-signout-cancel');
    if (title) title.textContent = t('sb.signout.title', null, 'Sign out');
    if (acctEl) {
      if (signOutAccountLabel) {
        acctEl.textContent = t('sb.signout.accountLine', { who: signOutAccountLabel }, 'Account: ' + signOutAccountLabel);
        acctEl.hidden = false;
      } else {
        acctEl.textContent = '';
        acctEl.hidden = true;
      }
    }
    if (body) {
      body.textContent =
        signOutInviteCount > 0
          ? t(
              'sb.signout.bodyWithInvites',
              { n: signOutInviteCount },
              'Sign out of your personal account? Your ' +
                signOutInviteCount +
                ' active temporary invitation(s) will remain online in Invited-only mode. You can manage or leave them in Onboarding.',
            )
          : t(
              'sb.signout.bodyNoInvites',
              null,
              'Sign out of this account on this device? Devices and private network access will disconnect immediately.',
            );
    }
    if (errEl) {
      if (signOutErrorState) {
        errEl.textContent = t(signOutErrorState.key, signOutErrorState.params, signOutErrorState.fallback);
        errEl.hidden = false;
      } else {
        errEl.textContent = '';
        errEl.hidden = true;
      }
    }
    if (manageBtn) {
      manageBtn.hidden = signOutInviteCount <= 0;
      manageBtn.textContent = t('sb.signout.manageInvites', null, 'Manage invitations…');
      manageBtn.disabled = signOutBusy;
    }
    if (confirmBtn) {
      confirmBtn.textContent = signOutBusy
        ? t('sb.signout.signingOut', null, 'Signing out…')
        : t('sb.signout.confirm', null, 'Sign out');
      confirmBtn.disabled = signOutBusy;
    }
    if (cancelBtn) {
      cancelBtn.textContent = t('common.cancel', null, 'Cancel');
      cancelBtn.disabled = signOutBusy;
    }
  }

  function closeSignOutDialog() {
    const modal = $('sb-signout-modal');
    if (modal) modal.hidden = true;
    signOutExpectedEpoch = null;
    signOutExpectedDeviceId = null;
    signOutExpectedServerUrl = null;
    signOutExpectedGeneration = null;
    signOutAccountLabel = null;
    signOutErrorState = null;
    const acctEl = $('sb-signout-account');
    if (acctEl) {
      acctEl.hidden = true;
      acctEl.textContent = '';
    }
    const err = $('sb-signout-error');
    if (err) {
      err.hidden = true;
      err.textContent = '';
    }
  }

  async function resolveActiveInviteCount() {
    try {
      const held = await invoke('cmd_invitations');
      if (held && Array.isArray(held.grants)) {
        const now = Date.now();
        const active = held.grants.filter(([, g]) => g && (!g.access_until_ms || g.access_until_ms > now));
        return active.length;
      }
    } catch (_) {
      /* fall back to status flag */
    }
    const s = state.status;
    if (s && s.has_invitations) return 1;
    const dv = state.deviceView;
    const orgs = (dv && dv.status && Array.isArray(dv.status.orgs)) ? dv.status.orgs : [];
    return orgs.filter((o) => o && o.temporary).length;
  }

  async function openSignOutDialog() {
    closeAccountMenu();
    clearSidebarError();
    const modal = $('sb-signout-modal');
    if (!modal || !isPersonalSignedIn()) return;
    const epochBefore = state.accountState ? state.accountState.auth_epoch : state.authEpoch;
    const deviceIdBefore = currentDeviceId();
    const serverUrlBefore = currentServerUrl();
    const generationBefore = currentConfigGeneration();
    const labelBefore = accountDisplayLabel();
    const inviteCount = await resolveActiveInviteCount();
    // Abort opening if identity changed while fetching invitation count.
    const epochNow = state.accountState ? state.accountState.auth_epoch : state.authEpoch;
    if (
      !isPersonalSignedIn() ||
      epochNow !== epochBefore ||
      currentDeviceId() !== deviceIdBefore ||
      currentServerUrl() !== serverUrlBefore ||
      currentConfigGeneration() !== generationBefore
    ) {
      return;
    }
    signOutExpectedEpoch = epochBefore;
    signOutExpectedDeviceId = deviceIdBefore;
    signOutExpectedServerUrl = serverUrlBefore;
    signOutExpectedGeneration = generationBefore;
    signOutAccountLabel = labelBefore;
    signOutInviteCount = inviteCount;
    signOutErrorState = null;
    modal.hidden = false;
    paintSignOutModal();
  }

  async function confirmSignOut() {
    if (signOutBusy) return;
    const expectedEpoch = signOutExpectedEpoch;
    const expectedDeviceId = signOutExpectedDeviceId;
    const expectedServerUrl = signOutExpectedServerUrl;
    const expectedGeneration = signOutExpectedGeneration;
    signOutBusy = true;
    signOutErrorState = null;
    paintSignOutModal();
    paintSidebarAccount();
    try {
      const payload = {};
      if (expectedEpoch !== null && expectedEpoch !== undefined) {
        payload.expectedEpoch = expectedEpoch;
      }
      if (expectedDeviceId) {
        payload.expectedDeviceId = expectedDeviceId;
      }
      if (expectedServerUrl) {
        payload.expectedServerUrl = expectedServerUrl;
      }
      if (expectedGeneration) {
        payload.expectedGeneration = expectedGeneration;
      }
      const res = await invoke('cmd_sign_out', payload);
      signOutBusy = false;
      closeSignOutDialog();
      if (res && typeof res === 'object' && res.stale === true) {
        if (res.snapshot && typeof res.snapshot === 'object') {
          applyAuthSnapshot(res.snapshot);
        } else {
          const snap = await refreshAccountState();
          if (!snap) await pollStatus();
        }
        paintSidebarAccount();
        return;
      }
      const reloadPending = Boolean(res && typeof res === 'object' && res.reload_pending === true);
      const snapCandidate =
        res && typeof res === 'object' && res.snapshot && typeof res.snapshot === 'object'
          ? res.snapshot
          : res;
      if (snapCandidate && typeof snapCandidate === 'object' && typeof snapCandidate.revision === 'number') {
        applyAuthSnapshot(snapCandidate);
      } else {
        const snap = await refreshAccountState();
        if (!snap) await pollStatus();
        void pollDeviceView();
      }
      if (reloadPending) {
        setSidebarNotice(
          'sb.signout.reloadPending',
          null,
          'Signed out. Personal access is closed; background service is finishing reload…',
        );
      }
      paintSidebarAccount();
    } catch (e) {
      signOutBusy = false;
      signOutErrorState = {
        key: 'sb.signout.failed',
        params: { err: e },
        fallback: 'Could not sign out: ' + e,
      };
      paintSignOutModal();
      paintSidebarAccount();
    }
  }

  async function startSwitchAccount(opts) {
    if (switchInFlight || signOutBusy) return null;
    closeAccountMenu();
    clearSidebarError();
    clearSidebarNotice();
    copyFeedbackState = null;
    const mySeq = ++switchSeq;
    activeSwitchOpId = null;
    switchCancelPending = false;
    switchInFlight = true;
    localSwitchApproval = {
      opId: null,
      kind: 'switch',
      userCode: '',
      verificationUrl: '',
      browserOpenFailed: false,
    };
    const deviceName =
      (opts && typeof opts.deviceName === 'string' && opts.deviceName.trim()) ||
      (state.status && state.status.device_name) ||
      '';
    paintSidebarAccount();
    let opId = null;
    try {
      const started = await invoke('cmd_switch_account_start', { deviceName });
      opId = normalizeOpId(started && started.op_id);
      if (mySeq !== switchSeq || switchCancelPending) {
        switchCancelPending = false;
        switchInFlight = false;
        activeSwitchOpId = null;
        localSwitchApproval = null;
        if (opId !== null) void invoke('cmd_login_cancel', { opId }).catch(() => {});
        paintSidebarAccount();
        paintSidebarProgress();
        return null;
      }
      activeSwitchOpId = opId;
      localSwitchApproval = {
        opId,
        kind: 'switch',
        userCode: (started && started.user_code) || '',
        verificationUrl: (started && (started.url || started.verification_url)) || '',
        browserOpenFailed: Boolean(started && (started.opened === false || started.browser_open_failed === true)),
      };
      paintSidebarProgress();
      if (opts && typeof opts.onStarted === 'function') {
        opts.onStarted(started);
      }
      const waitPayload = opId !== null ? { deviceName, opId } : { deviceName };
      const res = await invoke('cmd_switch_account_wait', waitPayload);
      if (mySeq !== switchSeq || (opId !== null && activeSwitchOpId !== opId)) {
        return null;
      }
      localSwitchApproval = null;
      activeSwitchOpId = null;
      switchInFlight = false;
      const snapCandidate =
        res && typeof res === 'object' && res.snapshot && typeof res.snapshot === 'object'
          ? res.snapshot
          : res;
      if (snapCandidate && typeof snapCandidate === 'object' && typeof snapCandidate.revision === 'number') {
        applyAuthSnapshot(snapCandidate);
      } else {
        const snap = await refreshAccountState();
        if (!snap) await pollStatus();
        void pollDeviceView();
      }
      paintSidebarAccount();
      return res;
    } catch (e) {
      if (mySeq !== switchSeq || (opId !== null && activeSwitchOpId !== opId)) {
        return null;
      }
      localSwitchApproval = null;
      activeSwitchOpId = null;
      switchInFlight = false;
      paintSidebarAccount();
      const text = String(e || '');
      if (!text.toLowerCase().includes('cancel')) {
        setSidebarError('sb.account.switchFailed', { err: e }, 'Could not switch account: ' + e);
      }
      throw e;
    }
  }

  function wireSidebarAccount() {
    const signInBtn = $('sb-signin-btn');
    if (signInBtn) {
      signInBtn.addEventListener('click', () => navigate('onboarding', 'focus=login'));
    }
    const accountBtn = $('sb-account-btn');
    const accountMenu = $('sb-account-menu');
    if (accountBtn && accountMenu) {
      accountBtn.addEventListener('click', (ev) => {
        if (ev && typeof ev.stopPropagation === 'function') ev.stopPropagation();
        const willOpen = accountMenu.hidden;
        accountMenu.hidden = !willOpen;
        accountBtn.setAttribute('aria-expanded', willOpen ? 'true' : 'false');
      });
    }
    const switchBtn = $('sb-switch-btn');
    if (switchBtn) {
      switchBtn.addEventListener('click', () => {
        void startSwitchAccount().catch(() => {});
      });
    }
    const switchCancel = $('sb-switch-cancel');
    if (switchCancel) {
      switchCancel.addEventListener('click', () => {
        const approval = activePendingApproval();
        const opId = normalizeOpId(approval && approval.opId) ?? normalizeOpId(activeSwitchOpId);
        if (opId !== null) {
          void invoke('cmd_login_cancel', { opId }).catch(() => {});
        } else if (switchInFlight) {
          // Never send an unbound empty cancel before `start` returns our
          // `op_id` (that could cancel another pending approval).
          switchCancelPending = true;
        }
      });
    }
    const copyUrlBtn = $('sb-approval-copy-url');
    if (copyUrlBtn) {
      copyUrlBtn.addEventListener('click', async () => {
        const approval = activePendingApproval();
        if (!approval || !approval.verificationUrl) return;
        const ok = await copyText(approval.verificationUrl);
        copyFeedbackState = ok
          ? { key: 'ob.login.copiedUrl', fallback: 'Link copied.' }
          : { key: 'ob.login.copyFailed', fallback: 'Could not copy to clipboard.' };
        paintSidebarProgress();
      });
    }
    const copyCodeBtn = $('sb-approval-copy-code');
    if (copyCodeBtn) {
      copyCodeBtn.addEventListener('click', async () => {
        const approval = activePendingApproval();
        if (!approval || !approval.userCode) return;
        const ok = await copyText(approval.userCode);
        copyFeedbackState = ok
          ? { key: 'ob.login.copiedCode', fallback: 'Code copied.' }
          : { key: 'ob.login.copyFailed', fallback: 'Could not copy to clipboard.' };
        paintSidebarProgress();
      });
    }
    const signOutBtn = $('sb-signout-btn');
    if (signOutBtn) {
      signOutBtn.addEventListener('click', () => void openSignOutDialog());
    }
    const confirmBtn = $('sb-signout-confirm');
    if (confirmBtn) {
      confirmBtn.addEventListener('click', () => void confirmSignOut());
    }
    const cancelBtn = $('sb-signout-cancel');
    if (cancelBtn) {
      cancelBtn.addEventListener('click', () => {
        if (!signOutBusy) closeSignOutDialog();
      });
    }
    const manageInvBtn = $('sb-signout-manage-invites');
    if (manageInvBtn) {
      manageInvBtn.addEventListener('click', () => {
        if (signOutBusy) return;
        closeSignOutDialog();
        navigate('onboarding', 'focus=held');
      });
    }
    const modal = $('sb-signout-modal');
    if (modal) {
      modal.addEventListener('click', (ev) => {
        if (ev && ev.target === modal && !signOutBusy) closeSignOutDialog();
      });
    }
    document.addEventListener('click', (ev) => {
      const target = ev && ev.target;
      if (
        accountMenu &&
        !accountMenu.hidden &&
        (!target || typeof target.closest !== 'function' || !target.closest('#sb-account-wrap'))
      ) {
        closeAccountMenu();
      }
    });
    document.addEventListener('keydown', (ev) => {
      if (ev && ev.key === 'Escape') {
        closeAccountMenu();
        if (!signOutBusy) closeSignOutDialog();
      }
    });
  }

  function paintChrome() {
    const s = state.status;
    if (s && s.agent_version) {
      setText('brand-version', 'v' + s.agent_version);
    }
    paintNavVisibility();
    paintConnIndicator();
    paintSidebarAccount();
  }

  /* ── boot ───────────────────────────────────────────────────────── */

  /* FR-84 D6 — the view this process was launched on, asked for ONCE. An
   * older/absent command (a stale front against a newer shell, or the test
   * harness) just means "no intent". */
  async function applyLaunchIntent() {
    try {
      const intent = await invoke('cmd_launch_intent');
      if (intent && typeof intent.view === 'string' && VIEWS.includes(intent.view)) {
        const target = '#/' + intent.view;
        if (window.location.hash !== target) {
          // replaceState: the launch view is where the app starts, not a
          // step a Back gesture should undo.
          history.replaceState(null, '', target);
        }
      }
    } catch (e) {
      console.debug('no launch intent', e);
    }
  }

  async function subscribeAuthEvents() {
    try {
      const evApi = window.__TAURI__ && window.__TAURI__.event;
      if (evApi && typeof evApi.listen === 'function') {
        await evApi.listen('meshharbor:auth-changed', (ev) => {
          const payload = ev && ev.payload !== undefined ? ev.payload : ev;
          applyAuthSnapshot(payload);
        });
      }
    } catch (e) {
      console.debug('auth event subscription unavailable', e);
    }
  }

  document.addEventListener('DOMContentLoaded', async () => {
    window.addEventListener('hashchange', () => {
      if (window.location.hash === lastAppliedHash) return;
      applyRoute();
    });
    wireSidebarAccount();
    await applyLaunchIntent();
    applyRoute();

    on('status', paintChrome);
    on('auth', paintChrome);
    on('deviceView', () => {
      paintNavVisibility();
      paintConnIndicator();
    });
    document.addEventListener('meshharbor:lang', () => {
      paintConnIndicator();
      paintSidebarAccount();
      paintSidebarProgress();
      paintSidebarNotice();
      paintSidebarError();
      paintSignOutModal();
    });

    // Subscribe to push auth events BEFORE initial cmd_account_state fetch so
    // no transition racing with startup is ever missed.
    await subscribeAuthEvents();

    void (async () => {
      const snap = await refreshAccountState();
      if (!snap) void pollStatus();
      void pollDeviceView();
    })();
    setInterval(pollStatus, 10000);
    // Peers/carriers move quickly; 2 s over the local pipe is cheap.
    setInterval(pollDeviceView, 2000);
  });

  return {
    invoke,
    $,
    show,
    hide,
    setText,
    fmtBytes,
    fmtRelative,
    on,
    get(key) {
      if (key === 'auth') return state.accountState;
      return state[key];
    },
    isPersonalSignedIn,
    isInvitedOnly,
    applyAuthSnapshot,
    refreshAccountState,
    openSignOutDialog,
    startSwitchAccount,
    copyText,
    getPendingApproval: activePendingApproval,
    navigate,
    currentView,
    currentQuery,
    refreshStatus: pollStatus,
    // FR-84 D6 — the Welcome's "waiting for an address" loop asks for a fresh
    // device view instead of waiting out the 2 s poll.
    refreshDeviceView: pollDeviceView,
  };
})();
