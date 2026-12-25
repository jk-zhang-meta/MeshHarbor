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

  function appLocale() {
    return window.MeshHarborI18n && window.MeshHarborI18n.getLang() === 'zh-CN' ? 'zh-CN' : 'en-US';
  }

  function fmtLocaleDateTime(epochOrIso) {
    if (epochOrIso == null || epochOrIso === '') return '';
    const d = epochOrIso instanceof Date ? epochOrIso : new Date(epochOrIso);
    if (Number.isNaN(d.getTime())) return String(epochOrIso);
    try {
      return d.toLocaleString(appLocale());
    } catch (_) {
      return d.toLocaleString();
    }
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

  const VIEWS = ['overview', 'devices', 'gpu', 'vpn', 'account', 'tunnels', 'recordings', 'settings', 'onboarding', 'welcome'];
  const PROTECTED_VIEWS = new Set(['devices', 'gpu', 'vpn', 'account', 'tunnels', 'recordings']);
  const DEFAULT_SERVER_STORAGE_KEY = 'meshharbor-desktop:default-server-url';
  const GUI_ERROR_PREFIX = '__MH_GUI_ERR__:';
  const GUI_ERROR_I18N = {
    SERVICE_UNAVAILABLE: ['err.serviceUnavailable', 'The device service is unavailable.'],
    SERVICE_BUSY: ['err.serviceBusy', 'The device service is busy. Try again shortly.'],
    NOT_ALLOWED: ['err.notAllowed', 'This action isn’t available here.'],
    MANAGEMENT_GRANT_REQUIRED: [
      'err.managementGrantRequired',
      'This action needs a management grant from an approved device or paired browser.',
    ],
    ADMIN_REQUIRED: ['err.adminRequired', 'This action requires a device administrator.'],
    INVALID_INPUT: ['err.invalidInput', 'Please check the entered values and try again.'],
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
  };

  const state = {
    status: null,
    deviceView: null,
    accountState: null,
    authEpoch: 0,
    identityKey: null,
    appMode: 'booting',
    appearance: 'system',
    defaultServerUrl: '',
    savedProfiles: [],
  };
  const listeners = {
    status: [],
    deviceView: [],
    auth: [],
    identityReset: [],
    appearance: [],
  };

  let lastAuthEpoch = -1;
  let lastAuthRevision = -1;
  let freshSeq = 0;
  let authFreshSeq = 0;
  let statusFreshSeq = 0;
  let prevSignedIn = null;
  let prevAuthEpoch = null;
  let prevIdentityKey = null;
  let prevAppMode = null;
  let prevProfileId = undefined;
  // Fallback identity tracking when backend/harness does not implement cmd_account_state.
  let prevFallbackSignedIn = null;
  let prevFallbackIdentityKey = null;
  let prevFallbackMode = null;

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

  function normalizeAppearance(mode) {
    const m = String(mode || '').trim().toLowerCase();
    if (m === 'light' || m === 'dark') return m;
    return 'system';
  }

  function applyAppearance(mode) {
    const normalized = normalizeAppearance(mode);
    state.appearance = normalized;
    if (document.documentElement && document.documentElement.dataset) {
      document.documentElement.dataset.theme = normalized;
    }
    if (document.body && document.body.dataset) {
      document.body.dataset.theme = normalized;
    }
    emit('appearance', normalized);
    document.dispatchEvent(new CustomEvent('meshharbor:appearance', { detail: normalized }));
    return normalized;
  }

  async function setAppearance(mode) {
    const normalized = applyAppearance(mode);
    try {
      const saved = await invoke('cmd_ui_appearance_set', { mode: normalized });
      if (typeof saved === 'string') return applyAppearance(saved);
    } catch (e) {
      console.debug('cmd_ui_appearance_set unavailable', e);
    }
    return normalized;
  }

  function validateDefaultServerUrl(raw) {
    const val = String(raw || '').trim();
    if (!val) return { ok: true, value: '' };
    if (/[\s\u0000-\u001f\u007f?#]/.test(val)) return { ok: false, value: val };
    const m = /^(https?):\/\/(.*)$/i.exec(val);
    if (!m) return { ok: false, value: val };
    const scheme = m[1].toLowerCase();
    const rest = m[2];
    if (!rest) return { ok: false, value: val };
    const slashIdx = rest.indexOf('/');
    const authority = slashIdx >= 0 ? rest.slice(0, slashIdx) : rest;
    if (!authority || authority.includes('@')) return { ok: false, value: val };
    let host = '';
    if (authority.startsWith('[')) {
      const m6 = /^\[([^\]]+)\](?::(\d+))?$/.exec(authority);
      if (!m6) return { ok: false, value: val };
      if (m6[2] !== undefined) {
        const port = Number(m6[2]);
        if (!Number.isInteger(port) || port < 1 || port > 65535) return { ok: false, value: val };
      }
      host = '[' + m6[1].toLowerCase() + ']';
    } else {
      const mh = /^([^:\[\]]+)(?::(\d+))?$/.exec(authority);
      if (!mh) return { ok: false, value: val };
      if (mh[2] !== undefined) {
        const port = Number(mh[2]);
        if (!Number.isInteger(port) || port < 1 || port > 65535) return { ok: false, value: val };
      }
      host = mh[1].toLowerCase();
      if (!host || host.startsWith('.') || host.endsWith('.') || host.includes('..')) {
        return { ok: false, value: val };
      }
    }
    const isLoopback = host === 'localhost' || host === '127.0.0.1' || host === '[::1]';
    if (scheme === 'http' && !isLoopback) return { ok: false, value: val };
    if (typeof URL === 'function') {
      try {
        const parsed = new URL(val);
        if (parsed.username || parsed.password || parsed.search || parsed.hash) {
          return { ok: false, value: val };
        }
      } catch (_) {
        return { ok: false, value: val };
      }
    }
    return { ok: true, value: val };
  }

  function readLocalDefaultServerUrl() {
    try {
      return String((window.localStorage && window.localStorage.getItem(DEFAULT_SERVER_STORAGE_KEY)) || '').trim();
    } catch (_) {
      return '';
    }
  }

  function writeLocalDefaultServerUrl(val, throwOnError) {
    try {
      if (window.localStorage) {
        if (val) window.localStorage.setItem(DEFAULT_SERVER_STORAGE_KEY, val);
        else if (typeof window.localStorage.removeItem === 'function') {
          window.localStorage.removeItem(DEFAULT_SERVER_STORAGE_KEY);
        } else {
          window.localStorage.setItem(DEFAULT_SERVER_STORAGE_KEY, '');
        }
      }
    } catch (e) {
      if (throwOnError) throw e;
    }
  }

  function isMissingTauriCommandError(err) {
    const raw =
      err && typeof err === 'object' && 'message' in err
        ? String(err.message || '')
        : String(err || '');
    const low = raw.toLowerCase();
    return (
      (low.includes('command') && low.includes('not found')) ||
      low.includes('unknown command') ||
      low.includes('not implemented')
    );
  }

  state.defaultServerUrl = readLocalDefaultServerUrl();

  function getDefaultServerUrl() {
    return state.defaultServerUrl || readLocalDefaultServerUrl() || '';
  }

  async function initDefaultServerUrl() {
    try {
      const res = await invoke('cmd_default_server_get');
      if (typeof res === 'string') {
        const clean = res.trim();
        state.defaultServerUrl = clean;
        writeLocalDefaultServerUrl(clean, false);
        document.dispatchEvent(new CustomEvent('meshharbor:default-server', { detail: clean }));
      } else if (res === null) {
        const cached = readLocalDefaultServerUrl();
        state.defaultServerUrl = cached || '';
      }
    } catch (e) {
      console.debug('cmd_default_server_get unavailable', e);
    }
  }

  async function setDefaultServerUrl(url) {
    const checked = validateDefaultServerUrl(url);
    if (!checked.ok) {
      throw new Error(GUI_ERROR_PREFIX + JSON.stringify({ code: 'SERVER_URL_INVALID', operation: 'default_server_set' }));
    }
    const val = checked.value;
    try {
      const res = await invoke('cmd_default_server_set', { url: val || null });
      if (val && (res === undefined || res === null)) {
        // Test stub without cmd_default_server_set handler: mirror to localStorage.
        writeLocalDefaultServerUrl(val, true);
        state.defaultServerUrl = val;
        document.dispatchEvent(new CustomEvent('meshharbor:default-server', { detail: val }));
        return val;
      }
      const persisted = typeof res === 'string' ? res.trim() : '';
      state.defaultServerUrl = persisted;
      writeLocalDefaultServerUrl(persisted, false);
      document.dispatchEvent(new CustomEvent('meshharbor:default-server', { detail: persisted }));
      return persisted;
    } catch (e) {
      if (isMissingTauriCommandError(e)) {
        writeLocalDefaultServerUrl(val, true);
        state.defaultServerUrl = val;
        document.dispatchEvent(new CustomEvent('meshharbor:default-server', { detail: val }));
        return val;
      }
      throw e;
    }
  }

  function isKnownGuiErrorCode(code) {
    return Object.prototype.hasOwnProperty.call(GUI_ERROR_I18N, code);
  }

  function parseGuiError(err) {
    if (!err) return null;
    if (typeof err === 'object' && typeof err.code === 'string') {
      const code = String(err.code).trim().toUpperCase();
      if (isKnownGuiErrorCode(code)) {
        return {
          code,
          operation: err.operation ? String(err.operation) : null,
          retryable: Boolean(err.retryable),
          reference_id: err.reference_id ? String(err.reference_id) : null,
          params: err.params && typeof err.params === 'object' ? err.params : null,
        };
      }
      // DirectoryFailure wrapper ({ code, message, status }) carries a nested __MH_GUI_ERR__ in message.
      if (typeof err.message === 'string' && err.message.trim()) {
        return parseGuiError(err.message);
      }
      return null;
    }
    const raw =
      typeof err === 'object' && 'message' in err
        ? String(err.message || '').trim()
        : String(err || '').trim();
    if (!raw) return null;
    const prefixIdx = raw.indexOf(GUI_ERROR_PREFIX);
    let jsonPart = null;
    if (prefixIdx >= 0) {
      jsonPart = raw.slice(prefixIdx + GUI_ERROR_PREFIX.length).trim();
    } else if (raw.startsWith('{') && raw.endsWith('}')) {
      jsonPart = raw;
    }
    if (!jsonPart) return null;
    try {
      const parsed = JSON.parse(jsonPart);
      if (parsed && typeof parsed === 'object' && typeof parsed.code === 'string') {
        const code = String(parsed.code).trim().toUpperCase();
        if (prefixIdx < 0 && !isKnownGuiErrorCode(code)) {
          return typeof parsed.message === 'string' && parsed.message.trim()
            ? parseGuiError(parsed.message)
            : null;
        }
        return {
          code,
          operation: parsed.operation ? String(parsed.operation) : null,
          retryable: Boolean(parsed.retryable),
          reference_id: parsed.reference_id ? String(parsed.reference_id) : null,
          params: parsed.params && typeof parsed.params === 'object' ? parsed.params : null,
        };
      }
    } catch (_) {
      /* invalid JSON */
    }
    return null;
  }

  function hasLeakyRawError(raw) {
    const low = String(raw || '').toLowerCase();
    return (
      low.includes('person-at-the-device') ||
      low.includes('sudo mh') ||
      /\bsudo\b/.test(low) ||
      low.includes('[other]') ||
      low.includes('localapi error:') ||
      low.includes('osascript') ||
      low.includes('encoder_cells_deny') ||
      low.includes('panicked at')
    );
  }

  function formatGuiError(err, fallbackOp) {
    const parsed = parseGuiError(err);
    if (parsed) {
      const entry = GUI_ERROR_I18N[parsed.code] || GUI_ERROR_I18N.UNEXPECTED;
      const params = parsed.params ? { ...parsed.params } : {};
      if (parsed.code === 'PROFILE_NEEDS_SIGNIN' && !params.account) {
        params.account = t('sb.account.signedInFallback', null, 'your account');
      }
      let msg = t(entry[0], params, entry[1]);
      if (parsed.reference_id) {
        msg += ' · ' + t('err.reference', { id: parsed.reference_id }, 'Reference ' + parsed.reference_id);
      }
      return msg;
    }
    const raw =
      err && typeof err === 'object' && 'message' in err
        ? String(err.message || '').trim()
        : String(err || '').trim();
    const low = raw.toLowerCase();
    if (
      low.includes('management grant') ||
      low.includes('paired browser') ||
      low.includes('management_grant_required')
    ) {
      return t(
        GUI_ERROR_I18N.MANAGEMENT_GRANT_REQUIRED[0],
        null,
        GUI_ERROR_I18N.MANAGEMENT_GRANT_REQUIRED[1],
      );
    }
    if (
      low.includes('person-at-the-device') ||
      low.includes('permission denied') ||
      low.includes('not allowed') ||
      low.includes('access denied') ||
      low.includes('unauthorized') ||
      low.includes('forbidden')
    ) {
      return t(GUI_ERROR_I18N.NOT_ALLOWED[0], null, GUI_ERROR_I18N.NOT_ALLOWED[1]);
    }
    if (
      low.includes('sudo') ||
      low.includes('administrator') ||
      low.includes('uac') ||
      low.includes('osascript') ||
      low.includes('elevation') ||
      low.includes('polkit')
    ) {
      if (low.includes('cancel')) {
        return t(GUI_ERROR_I18N.CANCELLED[0], null, GUI_ERROR_I18N.CANCELLED[1]);
      }
      return t(GUI_ERROR_I18N.ADMIN_REQUIRED[0], null, GUI_ERROR_I18N.ADMIN_REQUIRED[1]);
    }
    if (low.includes('cancel')) {
      return t(GUI_ERROR_I18N.CANCELLED[0], null, GUI_ERROR_I18N.CANCELLED[1]);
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
      return t(GUI_ERROR_I18N.SERVICE_UNAVAILABLE[0], null, GUI_ERROR_I18N.SERVICE_UNAVAILABLE[1]);
    }
    if (
      low.includes('server unreachable') ||
      low.includes('could not resolve') ||
      low.includes('connection reset') ||
      low.includes('dns')
    ) {
      return t(GUI_ERROR_I18N.SERVER_UNREACHABLE[0], null, GUI_ERROR_I18N.SERVER_UNREACHABLE[1]);
    }
    if (low.includes('timed out') || low.includes('timeout')) {
      return t(GUI_ERROR_I18N.SIGNIN_TIMEOUT[0], null, GUI_ERROR_I18N.SIGNIN_TIMEOUT[1]);
    }
    if (low.includes('reauth') || low.includes('re-enroll') || low.includes('revoked')) {
      return t(GUI_ERROR_I18N.REAUTH_REQUIRED[0], null, GUI_ERROR_I18N.REAUTH_REQUIRED[1]);
    }
    if (fallbackOp === 'switch') {
      return t('err.switchFailed', null, 'Couldn’t change accounts. Try again.');
    }
    if (fallbackOp === 'idle_signin') {
      return t('err.idleSignInFailed', null, 'Couldn’t start sign-in. Check the server address and try again.');
    }
    if (fallbackOp === 'idle_invite') {
      return t('err.idleInviteFailed', null, 'Couldn’t check this invite. Try again.');
    }
    if (fallbackOp === 'update_check') {
      return t('err.updateCheckFailed', null, 'Couldn’t check for updates. Try again.');
    }
    return t(GUI_ERROR_I18N.UNEXPECTED[0], null, GUI_ERROR_I18N.UNEXPECTED[1]);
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
      if (!a.signed_in) return false;
      if (a.is_guest === true && a.personal_enrolled !== true) return false;
      return a.signed_in;
    }
    const st = s !== undefined ? s : state.status;
    if (st) {
      if (isStatusReauthRequired(st) && !st.has_invitations) {
        return false;
      }
      if (st.is_guest === true && st.personal_enrolled !== true) {
        return false;
      }
      if (typeof st.personal_enrolled === 'boolean') return st.personal_enrolled;
      return Boolean(st.enrolled);
    }
    const view = dv !== undefined ? dv : state.deviceView;
    const node = view && view.status;
    if (node) {
      if (node.is_guest === true && node.personal_enrolled !== true) return false;
      if (typeof node.personal_enrolled === 'boolean') {
        return node.personal_enrolled;
      }
    }
    return false;
  }

  function guestFlagFromStatus(st) {
    if (!st || typeof st !== 'object') return null;
    if (typeof st.is_guest === 'boolean') return st.is_guest;
    if (st.enrolled === false) return false;
    if (st.personal_enrolled === true) return false;
    return null;
  }

  function guestFlagFromAuth(a) {
    if (!a || typeof a !== 'object') return null;
    if (a.signed_in === true) return false;
    if (a.status) {
      const fromSt = guestFlagFromStatus(a.status);
      if (fromSt !== null) return fromSt;
    }
    if (typeof a.is_guest === 'boolean') return a.is_guest;
    const mode = normalizeModeToken(a.mode || a.state);
    if (mode === 'idle' || mode === 'reauthRequired' || mode === 'signedIn') return false;
    return null;
  }

  function isGuestMode(s, dv, auth) {
    if (isPersonalSignedIn(s, dv, auth)) return false;
    if (s !== undefined && s !== null) {
      const explicit = guestFlagFromStatus(s);
      if (explicit !== null) return explicit;
    }
    if (auth !== undefined && auth !== null) {
      const explicit = guestFlagFromAuth(auth);
      if (explicit !== null) return explicit;
    }
    if (s === undefined && auth === undefined) {
      if (statusFreshSeq > authFreshSeq && state.status) {
        const fromFreshStatus = guestFlagFromStatus(state.status);
        if (fromFreshStatus !== null) return fromFreshStatus;
      }
      if (state.accountState) {
        const fromAuth = guestFlagFromAuth(state.accountState);
        if (fromAuth !== null) return fromAuth;
      }
      if (state.status) {
        const fromStatus = guestFlagFromStatus(state.status);
        if (fromStatus !== null) return fromStatus;
      }
    }
    const view = dv !== undefined ? dv : state.deviceView;
    if (view && view.status && typeof view.status.is_guest === 'boolean') {
      return view.status.is_guest;
    }
    return false;
  }

  function hasActiveInvitations(s, dv, auth) {
    const st = s !== undefined ? s : state.status;
    if (st) {
      if (st.has_invitations === true) return true;
      const stInvCount = st.invitations_count ?? st.guest_invite_count;
      if (typeof stInvCount === 'number' && Number.isFinite(stInvCount) && stInvCount > 0) {
        return true;
      }
    }
    const a = auth !== undefined ? auth : state.accountState;
    if (a) {
      const aInvCount = a.invitations_count ?? a.guest_invite_count;
      if (typeof aInvCount === 'number' && Number.isFinite(aInvCount) && aInvCount > 0) {
        return true;
      }
      if (a.status && a.status.has_invitations === true) return true;
    }
    const view = dv !== undefined ? dv : state.deviceView;
    const node = view && view.status;
    if (node && Array.isArray(node.orgs) && node.orgs.some((o) => o && o.temporary)) {
      return true;
    }
    return false;
  }

  function isAutoGuestMode(s, dv, auth) {
    return isGuestMode(s, dv, auth) && !hasActiveInvitations(s, dv, auth);
  }

  function invitedOnlyFromStatus(st) {
    if (!st || typeof st !== 'object') return null;
    if (st.is_guest === true && st.personal_enrolled !== true) return true;
    if (st.has_invitations === true) return true;
    const invCount = st.invitations_count ?? st.guest_invite_count;
    if (typeof invCount === 'number' && Number.isFinite(invCount)) {
      return invCount > 0;
    }
    if (st.has_invitations === false) return false;
    if (typeof st.personal_enrolled === 'boolean') {
      return Boolean(st.enrolled && !st.personal_enrolled);
    }
    return null;
  }

  function invitedOnlyFromAuth(a) {
    if (!a || typeof a !== 'object') return null;
    if (a.signed_in !== true && (a.is_guest === true || (a.status && a.status.is_guest === true))) {
      return true;
    }
    const invCount = a.invitations_count ?? a.guest_invite_count;
    if (typeof invCount === 'number' && Number.isFinite(invCount)) {
      return invCount > 0;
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
      if (node.is_guest === true && node.personal_enrolled !== true) {
        return true;
      }
      if (Array.isArray(node.orgs) && node.orgs.some((o) => o && o.temporary)) {
        return true;
      }
      if (node.personal_enrolled === false && node.node_id) {
        return true;
      }
    }
    return false;
  }

  function normalizeModeToken(rawMode) {
    if (typeof rawMode !== 'string') return null;
    const m = rawMode.trim();
    if (m === 'booting') return 'booting';
    if (m === 'idle' || m === 'standby' || m === 'signed_out' || m === 'signedOut') return 'idle';
    if (m === 'guest' || m === 'invited_only' || m === 'invitedOnly') return 'guest';
    if (m === 'signedIn' || m === 'signed_in') return 'signedIn';
    if (m === 'reauthRequired' || m === 'reauth_required') return 'reauthRequired';
    return null;
  }

  function computeAppMode(snapOverride) {
    const auth = snapOverride !== undefined ? snapOverride : state.accountState;
    const s = state.status;
    if (auth === null && s === null) return 'booting';
    if (auth && auth.phase === 'checking') return 'booting';

    if (auth) {
      // Allow fresh cmd_status transitions between standby <-> invited-only when
      // a legacy harness updates cmd_status directly without emitting auth-changed.
      if (
        snapOverride === undefined &&
        statusFreshSeq > authFreshSeq &&
        s &&
        !auth.signed_in &&
        auth.phase !== 'reauthRequired'
      ) {
        if (isStatusReauthRequired(s) && !s.has_invitations) return 'reauthRequired';
        if (isInvitedOnly(s, state.deviceView, null)) return 'guest';
        return 'idle';
      }
      const explicit = normalizeModeToken(auth.mode || auth.state);
      if (explicit) {
        const statusForCheck = snapOverride !== undefined ? (auth.status || null) : s;
        const dvForCheck = snapOverride !== undefined ? null : state.deviceView;
        if (explicit === 'idle' && isGuestMode(statusForCheck, dvForCheck, auth)) return 'guest';
        return explicit;
      }
      if (auth.phase === 'reauthRequired') return 'reauthRequired';
      if (auth.signed_in === true) return 'signedIn';
      if (isInvitedOnly(s, state.deviceView, auth)) return 'guest';
      return 'idle';
    }

    if (s) {
      if (isStatusReauthRequired(s) && !s.has_invitations) return 'reauthRequired';
      if (isPersonalSignedIn(s, state.deviceView, null)) return 'signedIn';
      if (isInvitedOnly(s, state.deviceView, null)) return 'guest';
    }
    return 'idle';
  }

  function syncAppModeDom() {
    const next = computeAppMode();
    state.appMode = next;
    if (document.body && document.body.dataset) {
      document.body.dataset.appMode = next;
    }
    return next;
  }

  function getSavedProfiles() {
    const a = state.accountState;
    if (a && Array.isArray(a.saved_profiles)) return a.saved_profiles;
    return Array.isArray(state.savedProfiles) ? state.savedProfiles : [];
  }

  function clearAccountScopedStatus(st) {
    const base = st && typeof st === 'object' ? st : {};
    return {
      enrolled: false,
      personal_enrolled: false,
      has_invitations: false,
      is_guest: false,
      agent_id: '',
      tenant_id: '',
      server_url: '',
      device_name: '',
      overlay_ip: null,
      attention: null,
      attention_reason: null,
      attention_message: null,
      name_sync: null,
      config_generation: null,
      agent_version: base.agent_version || '',
      service_running: Boolean(base.service_running),
      service_kind: base.service_kind || 'notInstalled',
      config_split: Boolean(base.config_split),
      log_dir: base.log_dir || '',
      config_dir: base.config_dir || '',
    };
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
    const keepAccount =
      signedIn || mode === 'reauthRequired' || mode === 'reauth_required' || raw.phase === 'reauthRequired';
    const account = keepAccount && raw.account ? raw.account : null;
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
    const rawInvCount =
      raw.invitations_count !== undefined && raw.invitations_count !== null
        ? raw.invitations_count
        : raw.guest_invite_count;
    const invitationsCount =
      typeof rawInvCount === 'number' && Number.isFinite(rawInvCount)
        ? rawInvCount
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
      is_guest: !signedIn && Boolean(raw.is_guest || (raw.status && raw.status.is_guest === true)),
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
    const wasGuest =
      prevAppMode === 'guest' ||
      Boolean(state.status && state.status.is_guest === true) ||
      Boolean(state.accountState && state.accountState.is_guest === true) ||
      Boolean(state.deviceView && state.deviceView.status && state.deviceView.status.is_guest === true);
    const nextMode = computeAppMode(snap);
    const leftGuest = wasGuest && (!snap.is_guest || nextMode !== 'guest');
    const nextProfileId = snap.active_profile_id !== undefined ? snap.active_profile_id : null;
    const lostSignedIn = prevSignedIn === true && !snap.signed_in;
    const gainedSignedIn = prevSignedIn === false && snap.signed_in === true;
    const modeChanged =
      prevAppMode !== null &&
      prevAppMode !== 'booting' &&
      nextMode !== 'booting' &&
      nextMode !== prevAppMode;
    const profileChanged =
      prevProfileId !== undefined && nextProfileId !== prevProfileId;
    const epochChanged = prevAuthEpoch !== null && snap.auth_epoch !== prevAuthEpoch;
    const keyChanged = prevIdentityKey !== null && snap.identity_key !== prevIdentityKey;
    const shouldReset =
      hadPrevious &&
      (lostSignedIn || gainedSignedIn || modeChanged || profileChanged || epochChanged || keyChanged);

    lastAuthEpoch = snap.auth_epoch;
    lastAuthRevision = snap.revision;
    authFreshSeq = ++freshSeq;
    state.accountState = snap;
    state.authEpoch = snap.auth_epoch;
    state.identityKey = snap.identity_key;
    if (Array.isArray(snap.saved_profiles)) {
      state.savedProfiles = snap.saved_profiles;
    }
    if (snap.status) {
      state.status = snap.status;
      statusFreshSeq = authFreshSeq;
    } else if (shouldReset) {
      // Never spread old account fields across accounts when snap.status is absent.
      const base = clearAccountScopedStatus(state.status);
      const hasInv =
        snap.invitations_count !== null
          ? snap.invitations_count > 0
          : nextMode === 'guest';
      state.status = {
        ...base,
        personal_enrolled: snap.signed_in,
        has_invitations: hasInv,
        is_guest: Boolean(snap.is_guest),
        enrolled: snap.signed_in || hasInv || Boolean(snap.is_guest),
      };
      statusFreshSeq = authFreshSeq;
    } else if (state.status && (snap.invitations_count !== null || snap.mode || snap.state || snap.is_guest)) {
      const hasInv =
        snap.invitations_count !== null
          ? snap.invitations_count > 0
          : nextMode === 'guest' && !snap.is_guest
            ? true
            : nextMode === 'idle'
              ? false
              : Boolean(state.status.has_invitations);
      state.status = {
        ...(snap.signed_in ? state.status : clearAccountScopedStatus(state.status)),
        personal_enrolled: snap.signed_in,
        has_invitations: hasInv,
        is_guest: Boolean(snap.is_guest),
        enrolled: snap.signed_in || hasInv || Boolean(snap.is_guest),
      };
      statusFreshSeq = authFreshSeq;
    }
    const hasEmbeddedDv = Object.prototype.hasOwnProperty.call(raw, 'deviceView');
    if (hasEmbeddedDv) {
      state.deviceView = raw.deviceView || null;
    } else if (shouldReset || leftGuest || nextMode === 'idle' || nextMode === 'reauthRequired') {
      // Drop prior identity's peer/org/guest view immediately so nothing from
      // the old account or retired Guest session is painted into the new UI.
      state.deviceView = null;
      deviceViewApplied = ++deviceViewSeq;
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
          'Signed out. Finishing disconnection…',
        );
      }
    } else if (sidebarNoticeState && RELOAD_PENDING_NOTICE_KEYS.has(sidebarNoticeState.key)) {
      clearSidebarNotice();
    }

    prevSignedIn = snap.signed_in;
    prevAuthEpoch = snap.auth_epoch;
    prevIdentityKey = snap.identity_key;
    if (nextMode !== 'booting') prevAppMode = nextMode;
    prevProfileId = nextProfileId;

    // Synchronously wipe every view's caches, timers, and DOM BEFORE rendering
    // the new snapshot.
    if (shouldReset) {
      closeAccountMenu();
      closeSignOutDialog();
      closeManageProfiles();
      closeSwitchConfirmModal(false);
      clearSidebarError();
      if (!snap.operation || (snap.operation.kind !== 'switch' && snap.operation.kind !== 'sign_in') || (activeSwitchOpId !== null && snapOpId !== null && snapOpId !== activeSwitchOpId)) {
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
        appMode: nextMode,
        reason: lostSignedIn ? 'sign_out' : 'account_switch',
      });
    } else if (!snap.signed_in && nextMode !== 'reauthRequired' && !signOutBusy) {
      closeSignOutDialog();
    } else if (
      !signOutBusy &&
      ((signOutExpectedGeneration && snap.config_generation && snap.config_generation !== signOutExpectedGeneration) ||
        (signOutExpectedServerUrl && snap.server_url && snap.server_url !== signOutExpectedServerUrl) ||
        (signOutExpectedDeviceId && snap.device_id && snap.device_id !== signOutExpectedDeviceId))
    ) {
      closeSignOutDialog();
    }

    syncAppModeDom();
    emit('auth', snap);
    if (state.status && (snap.status || shouldReset || snap.invitations_count !== null || snap.mode || snap.state)) {
      emit('status', state.status);
    }
    if (hasEmbeddedDv && state.deviceView !== null) {
      emit('deviceView', state.deviceView);
    }

    paintChrome();

    // Immediate redirect if user was on a feature surface when not signedIn.
    if (isAuthResolved() && state.appMode !== 'signedIn' && PROTECTED_VIEWS.has(currentView())) {
      navigate('overview');
    }

    if (
      (state.appMode === 'signedIn' || state.appMode === 'guest') &&
      (shouldReset || (!hadPrevious && state.deviceView === null)) &&
      !hasEmbeddedDv
    ) {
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
    // P1-11: allocate sequence BEFORE dispatch so an older slow poll can never
    // regress newer status written by a faster push-triggered poll or auth snapshot.
    const mySeq = ++freshSeq;
    try {
      const s = await invoke('cmd_status');
      if (!s) return;
      // Never let a stale status poll from a prior epoch/snapshot or older request overwrite fresh state.
      if (mySeq < statusFreshSeq) return;
      if (state.accountState !== null && (state.authEpoch !== epochBefore || authFreshSeq !== authSeqBefore)) {
        return;
      }

      // Fallback identity reset detection when cmd_account_state is not used.
      if (state.accountState === null) {
        const signedIn =
          isStatusReauthRequired(s) && !s.has_invitations
            ? false
            : s.is_guest === true && s.personal_enrolled !== true
              ? false
              : typeof s.personal_enrolled === 'boolean'
                ? s.personal_enrolled
                : Boolean(s.enrolled);
        const idKey = signedIn
          ? [s.server_url || '', s.tenant_id || '', s.agent_id || ''].join('|')
          : null;
        const nextFallbackMode =
          isStatusReauthRequired(s) && !s.has_invitations
            ? 'reauthRequired'
            : signedIn
              ? 'signedIn'
              : invitedOnlyFromStatus(s)
                ? 'guest'
                : 'idle';
        const hadPrev = prevFallbackSignedIn !== null;
        const lostSignedIn = prevFallbackSignedIn === true && !signedIn;
        const gainedSignedIn = prevFallbackSignedIn === false && signedIn;
        const modeChanged = prevFallbackMode !== null && nextFallbackMode !== prevFallbackMode;
        const keyChanged =
          prevFallbackIdentityKey !== null &&
          idKey !== null &&
          idKey !== prevFallbackIdentityKey;
        const shouldReset = hadPrev && (lostSignedIn || gainedSignedIn || modeChanged || keyChanged);
        state.identityKey = idKey;
        prevFallbackSignedIn = signedIn;
        prevFallbackIdentityKey = idKey;
        prevFallbackMode = nextFallbackMode;
        if (shouldReset) {
          state.authEpoch += 1;
          state.status = s;
          state.deviceView = null;
          closeAccountMenu();
          closeSignOutDialog();
          closeManageProfiles();
          closeSwitchConfirmModal(false);
          clearSidebarError();
          syncAppModeDom();
          emit('identityReset', {
            authEpoch: state.authEpoch,
            identityEpoch: state.authEpoch,
            identityKey: idKey,
            signedIn,
            appMode: nextFallbackMode,
            reason: lostSignedIn ? 'sign_out' : 'account_switch',
          });
        }
      }

      if (mySeq < statusFreshSeq) return;
      const prevModeBeforeStatus = state.appMode;
      const prevStatusWasGuest = Boolean(
        (state.status && state.status.is_guest === true) ||
        (state.deviceView && state.deviceView.status && state.deviceView.status.is_guest === true),
      );
      statusFreshSeq = mySeq;
      state.status = s;
      const nextModeAfterStatus = syncAppModeDom();
      const leftGuestOrStandby =
        nextModeAfterStatus === 'idle' ||
        nextModeAfterStatus === 'reauthRequired' ||
        s.enrolled === false ||
        (prevStatusWasGuest && s.is_guest === false) ||
        (prevModeBeforeStatus === 'guest' && nextModeAfterStatus !== 'guest');
      if (leftGuestOrStandby) {
        state.deviceView = null;
        deviceViewApplied = ++deviceViewSeq;
      }
      emit('status', s);
      if (isAuthResolved() && state.appMode !== 'signedIn' && PROTECTED_VIEWS.has(currentView())) {
        navigate('overview');
      }
      if ((state.appMode === 'signedIn' || state.appMode === 'guest') && state.deviceView === null) {
        void pollDeviceView();
      }
    } catch (e) {
      console.error('cmd_status failed', e);
    }
  }

  let deviceViewSeq = 0;
  let deviceViewApplied = 0;

  let deviceViewInFlight = null;

  function pollDeviceView() {
    // Zero-leak polling: never poll cmd_device_view in booting, idle, or reauthRequired.
    if (state.appMode !== 'signedIn' && state.appMode !== 'guest') return Promise.resolve();
    if (deviceViewInFlight && deviceViewInFlight.epoch === state.authEpoch) {
      return deviceViewInFlight.promise;
    }
    const epochBefore = state.authEpoch;
    const mySeq = ++deviceViewSeq;
    const promise = (async () => {
      try {
        const dv = await invoke('cmd_device_view');
        if (state.authEpoch !== epochBefore || mySeq < deviceViewApplied) return;
        if (state.appMode !== 'signedIn' && state.appMode !== 'guest') return;
        deviceViewApplied = mySeq;
        emit('deviceView', dv);
      } catch (e) {
        console.error('cmd_device_view failed', e);
      } finally {
        if (deviceViewInFlight && deviceViewInFlight.promise === promise) {
          deviceViewInFlight = null;
        }
      }
    })();
    deviceViewInFlight = { epoch: epochBefore, promise };
    return promise;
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
  let lastReportedRoute = null;
  let lastAppliedWindowIntentRev = 0;
  const reportedLeases = Object.create(null);
  // Account approval and a local management request can overlap. Each can
  // release only its own reason for keeping this WebView alive.
  const loginLeaseOwners = new Set();

  // P1-28: strictly monotonic per-document generation so in-place page reloads
  // inside the same native WebView instance automatically retire prior-document
  // client leases during `cmd_window_ready`.
  const DOCUMENT_GEN = (() => {
    try {
      const store = typeof window !== 'undefined' && window.sessionStorage;
      if (store && typeof store.getItem === 'function' && typeof store.setItem === 'function') {
        const prev = Number(store.getItem('__mh_main_doc_gen__')) || 0;
        const next = prev + 1;
        store.setItem('__mh_main_doc_gen__', String(next));
        return next;
      }
    } catch (_) {
      /* ignore */
    }
    return Math.max(1, (Date.now() % 0x7fffffff) * 1024 + Math.floor(Math.random() * 1024));
  })();

  function setLifecycleLease(kind, active, owner = 'account') {
    const key = String(kind || '').trim();
    if (!key) return;
    if (key === 'login_interactive') {
      if (active) loginLeaseOwners.add(owner);
      else loginLeaseOwners.delete(owner);
    }
    const next = key === 'login_interactive' ? loginLeaseOwners.size > 0 : Boolean(active);
    if (reportedLeases[key] === next) return;
    reportedLeases[key] = next;
    const inst =
      typeof window !== 'undefined' && typeof window.__MH_MAIN_INSTANCE_ID__ === 'number'
        ? window.__MH_MAIN_INSTANCE_ID__
        : null;
    try {
      const p = invoke('cmd_set_lifecycle_lease', {
        kind: key,
        active: next,
        instanceId: inst,
        docGen: DOCUMENT_GEN,
      });
      if (p && typeof p.catch === 'function') p.catch(() => {});
    } catch (_) {
      /* ignore in test harnesses */
    }
  }

  function currentRouteForPersist(view) {
    const h = window.location.hash || '';
    const qIdx = h.indexOf('?');
    const qs = qIdx >= 0 ? h.slice(qIdx + 1) : '';
    return '/' + view + (qs ? '?' + qs : '');
  }

  function reportRoute(rawRoute) {
    const route = String(rawRoute || '').trim();
    if (!route || route === lastReportedRoute) return;
    lastReportedRoute = route;
    try {
      const p = invoke('cmd_report_main_route', { route });
      if (p && typeof p.catch === 'function') p.catch(() => {});
    } catch (_) {
      /* ignore in test harnesses */
    }
  }

  function reportMainRoute(view) {
    reportRoute(currentRouteForPersist(view));
  }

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
    if (PROTECTED_VIEWS.has(view) && isAuthResolved() && state.appMode !== 'signedIn') {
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
    if (PROTECTED_VIEWS.has(view) && isAuthResolved() && state.appMode !== 'signedIn') {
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
      const isCurrent = a.dataset.view === view;
      a.classList.toggle('active', isCurrent);
      if (isCurrent) a.setAttribute('aria-current', 'page');
      else a.removeAttribute('aria-current');
    });
    // Views listen for this to kick an immediate refresh on entry.
    document.dispatchEvent(new CustomEvent('meshharbor:view', { detail: view }));
    reportMainRoute(view);
  }

  /* ── sidebar chrome: nav visibility + connection indicator ──────── */

  function setConnInteractive(interactive) {
    const ind = $('conn-indicator');
    if (!ind) return;
    if (interactive) {
      ind.setAttribute('role', 'button');
      ind.setAttribute('tabindex', '0');
      ind.classList.add('is-interactive');
    } else {
      ind.removeAttribute('role');
      ind.removeAttribute('tabindex');
      ind.classList.remove('is-interactive');
    }
  }

  function paintConnIndicator() {
    const dot = $('conn-dot');
    const label = $('conn-label');
    if (!dot || !label) return;

    const mode = syncAppModeDom();
    const auth = state.accountState;
    const s = state.status;
    const dv = state.deviceView;

    if (mode === 'booting') {
      setConnInteractive(false);
      dot.className = 'dot dot-warn';
      label.textContent = t('conn.connecting', null, 'Connecting…');
      return;
    }

    if (mode === 'reauthRequired') {
      setConnInteractive(true);
      dot.className = 'dot dot-warn';
      label.textContent = t('conn.reauthRequired', null, 'Sign in again');
      return;
    }

    setConnInteractive(false);

    if (mode === 'idle') {
      dot.className = 'dot dot-off';
      label.textContent = t('conn.notSignedIn', null, 'Not signed in');
      return;
    }

    if (mode === 'guest') {
      const autoGuest = isAutoGuestMode();
      if (dv === null) {
        dot.className = 'dot dot-warn';
        label.textContent = autoGuest
          ? t('guest.autoConnecting', null, 'Guest · Connecting…')
          : t('guest.connecting', null, 'Connecting to invitation…');
        return;
      }
      if (!dv.available) {
        dot.className = 'dot dot-off';
        label.textContent = autoGuest
          ? t('conn.serviceOffline', null, 'Service offline')
          : t('guest.offline', null, 'Invitation offline');
        return;
      }
      const st = dv.status || {};
      const tempOrgConnected =
        Array.isArray(st.orgs) && st.orgs.some((o) => o && o.temporary && o.connected);
      if (tempOrgConnected || st.connected) {
        dot.className = autoGuest ? 'dot dot-guest' : 'dot dot-warn';
        label.textContent = autoGuest
          ? t('guest.modeChip', null, 'Guest')
          : t('guest.connected', null, 'Guest connected');
      } else {
        dot.className = 'dot dot-warn';
        label.textContent = autoGuest
          ? t('guest.autoConnecting', null, 'Guest · Connecting…')
          : t('guest.connecting', null, 'Connecting to invitation…');
      }
      return;
    }

    // mode === 'signedIn'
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
      label.textContent = t('conn.inviteConnectedPrimaryOff', null, 'Guest connected');
    } else if (anyOrgConnected) {
      dot.className = 'dot dot-warn';
      label.textContent = t('conn.partialConnected', null, 'Partially connected');
    } else if (isStatusReauthRequired(s)) {
      setConnInteractive(true);
      dot.className = 'dot dot-warn';
      label.textContent = t('conn.reauthRequired', null, 'Sign in again');
    } else {
      dot.className = 'dot dot-warn';
      label.textContent = t('conn.serverUnreachable', null, 'Server unreachable');
    }
  }

  function paintNavVisibility() {
    const mode = syncAppModeDom();
    const visibleByMode = {
      booting: new Set([]),
      idle: new Set(['overview', 'settings']),
      guest: new Set(['overview', 'onboarding', 'settings']),
      reauthRequired: new Set(['overview', 'settings']),
      signedIn: new Set(['overview', 'devices', 'gpu', 'vpn', 'account', 'tunnels', 'recordings', 'settings', 'onboarding']),
    };
    const allowed = visibleByMode[mode] || visibleByMode.idle;
    for (const v of ['overview', 'devices', 'gpu', 'vpn', 'account', 'tunnels', 'recordings', 'settings', 'onboarding']) {
      const link = document.querySelector('#nav a[data-view="' + v + '"]');
      if (link) link.hidden = !allowed.has(v);
    }
    const onboardNav = document.querySelector('#nav a[data-view="onboarding"]');
    if (onboardNav) {
      onboardNav.classList.toggle('nav-onboard', mode !== 'signedIn');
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
  let copyFeedbackSeq = 0;
  let copyFeedbackTimer = null;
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
  let signOutPriorFocus = null;
  let profileSwitchBusy = false;
  let profileSwitchPreflight = false;
  let switchPreflightSeq = 0;
  let pendingSwitchConfirm = null;
  let switchConfirmPriorFocus = null;
  let switchConfirmEls = null;
  let lastSidebarProfilesSig = '';
  let profileDeleteBusy = false;
  let pendingDeleteProfile = null;
  let profilesModalPriorFocus = null;

  function focusSafe(el) {
    if (el && typeof el.focus === 'function') {
      try { el.focus(); } catch (_) {}
    }
  }

  function isElementVisible(el) {
    if (!el || el.hidden || el.disabled) return false;
    if (el.getAttribute && el.getAttribute('aria-hidden') === 'true') return false;
    return true;
  }

  function focusableIn(container) {
    if (!container || typeof container.querySelectorAll !== 'function') return [];
    const nodes = container.querySelectorAll(
      'button, [href], input, select, textarea, [tabindex]:not([tabindex="-1"])',
    );
    const out = [];
    for (const n of nodes) {
      if (!isElementVisible(n)) continue;
      if (n.closest && n.closest('[hidden]')) continue;
      out.push(n);
    }
    return out;
  }

  function trapModalFocus(modal, ev) {
    if (!modal || modal.hidden || !ev || ev.key !== 'Tab') return false;
    const items = focusableIn(modal);
    if (!items.length) return false;
    const first = items[0];
    const last = items[items.length - 1];
    const active = document.activeElement;
    if (ev.shiftKey) {
      if (active === first || !modal.contains || !modal.contains(active)) {
        ev.preventDefault();
        focusSafe(last);
        return true;
      }
    } else if (active === last || !modal.contains || !modal.contains(active)) {
      ev.preventDefault();
      focusSafe(first);
      return true;
    }
    return false;
  }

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

  function closeAccountMenu(restoreFocus) {
    const menu = $('sb-account-menu');
    const btn = $('sb-account-btn');
    if (menu) menu.hidden = true;
    if (btn) btn.setAttribute('aria-expanded', 'false');
    if (restoreFocus) focusSafe(btn);
  }

  function openAccountMenu(focusFirst) {
    const menu = $('sb-account-menu');
    const btn = $('sb-account-btn');
    if (!menu || !btn) return;
    renderSidebarProfiles();
    menu.hidden = false;
    btn.setAttribute('aria-expanded', 'true');
    if (focusFirst) {
      const items = focusableIn(menu);
      if (items.length) focusSafe(items[0]);
    }
  }

  function profileServerDisplay(p) {
    if (!p) return '';
    let host = (p.server_host && String(p.server_host).trim()) || '';
    const rawUrl = (p.server_url && String(p.server_url).trim()) || '';
    if (!rawUrl) return host;
    const m = /^https?:\/\/([^/?#]+)(\/[^?#]*)?/i.exec(rawUrl);
    if (!m) return host;
    if (!host) host = m[1];
    const cleanPath = (m[2] || '').replace(/\/+$/, '');
    return cleanPath ? host + cleanPath : host;
  }

  function profileSubline(p, showHost, allProfiles) {
    if (!p) return '';
    const dispLabel = (p.label || p.email || p.device_name || '').trim();
    const orgOrTenant = (p.org_name && String(p.org_name).trim()) || (p.tenant_id && String(p.tenant_id).trim()) || '';
    const email = (p.email && String(p.email).trim()) || '';
    const hostDisp = profileServerDisplay(p);
    const profilesList = Array.isArray(allProfiles) ? allProfiles : getSavedProfiles();
    const sharesEmailOrHost = profilesList.some(
      (o) =>
        o &&
        o !== p &&
        o.profile_id !== p.profile_id &&
        ((email && o.email && String(o.email).trim() === email) ||
          (p.server_host && o.server_host && String(o.server_host).trim() === String(p.server_host).trim())),
    );
    const parts = [];
    if (sharesEmailOrHost) {
      if (orgOrTenant) parts.push(orgOrTenant);
      if (email && !parts.includes(email)) parts.push(email);
      if (hostDisp && !parts.includes(hostDisp)) parts.push(hostDisp);
      if (p.tenant_id && p.org_name && !parts.includes(p.tenant_id)) {
        const sameOrgAndHost = profilesList.some(
          (o) =>
            o &&
            o !== p &&
            o.profile_id !== p.profile_id &&
            o.org_name === p.org_name &&
            profileServerDisplay(o) === hostDisp,
        );
        if (sameOrgAndHost) parts.push(String(p.tenant_id).trim());
      }
      return parts.join(' · ');
    }
    if (orgOrTenant && orgOrTenant !== dispLabel) parts.push(orgOrTenant);
    if (email && email !== dispLabel && !parts.includes(email)) parts.push(email);
    const hasNonRootPath = Boolean(hostDisp && p.server_host && hostDisp !== String(p.server_host).trim());
    if ((showHost || !parts.length || hasNonRootPath) && hostDisp && !parts.includes(hostDisp)) {
      parts.push(hostDisp);
    }
    return parts.join(' · ');
  }

  function profileStatusCaption(p) {
    if (p.active) return t('switcher.active', null, 'Active account');
    if (p.credential_state === 'reauthRequired') return t('switcher.reauthRequired', null, 'Sign in again');
    if (p.credential_state === 'signedOut') return t('switcher.signedOut', null, 'Signed out');
    if (p.last_used_at_ms) {
      const when = fmtLocaleDateTime(p.last_used_at_ms);
      return t('switcher.lastUsed', { date: when }, 'Last used ' + when);
    }
    return t('switcher.signedOut', null, 'Signed out');
  }

  function renderSidebarProfiles() {
    const header = $('sb-profiles-header');
    if (header) header.textContent = t('switcher.accounts', null, 'Accounts');
    const addBtn = $('sb-add-account-btn');
    if (addBtn) {
      addBtn.textContent = t('switcher.addAccount', null, 'Add Account…');
      addBtn.disabled = switchInFlight || signOutBusy || profileSwitchBusy || profileSwitchPreflight;
    }
    const manageBtn = $('sb-manage-profiles-btn');
    if (manageBtn) {
      manageBtn.textContent = t('switcher.manageProfiles', null, 'Manage Profiles…');
      manageBtn.disabled = switchInFlight || signOutBusy || profileSwitchBusy || profileSwitchPreflight;
    }
    const list = $('sb-profiles-list');
    if (!list) return;
    const profiles = getSavedProfiles();
    if (!profiles.length) {
      lastSidebarProfilesSig = '';
      list.replaceChildren();
      list.hidden = true;
      return;
    }
    list.hidden = false;
    const lang = window.MeshHarborI18n ? window.MeshHarborI18n.getLang() : 'en';
    const rowDisabled = profileSwitchBusy || profileSwitchPreflight || switchInFlight || signOutBusy;
    const multi = profiles.length > 1;
    const sigParts = [lang, rowDisabled ? '1' : '0'];
    for (const p of profiles) {
      const dispLabel = (p.label || p.email || p.device_name || 'U').trim();
      sigParts.push(
        [
          p.profile_id || '',
          p.active ? '1' : '0',
          dispLabel,
          profileSubline(p, multi, profiles),
          profileStatusCaption(p),
        ].join('\u0001'),
      );
    }
    const sig = sigParts.join('\u0000');
    if (sig === lastSidebarProfilesSig && list.children.length === profiles.length) {
      return;
    }
    const activeEl = document.activeElement;
    const focusedProfileId =
      activeEl && list.contains && list.contains(activeEl) && activeEl.dataset && activeEl.dataset.profileId
        ? activeEl.dataset.profileId
        : null;
    lastSidebarProfilesSig = sig;
    list.replaceChildren();
    for (const p of profiles) {
      const row = document.createElement('button');
      row.type = 'button';
      row.className = 'sb-profile-row' + (p.active ? ' is-active' : '');
      row.setAttribute('role', 'menuitem');
      row.dataset.profileId = p.profile_id || '';
      if (p.active) row.setAttribute('aria-current', 'true');
      row.disabled = rowDisabled;

      const avatar = document.createElement('span');
      avatar.className = 'sb-profile-avatar';
      avatar.setAttribute('aria-hidden', 'true');
      const dispLabel = (p.label || p.email || p.device_name || 'U').trim();
      avatar.textContent = (dispLabel.charAt(0) || 'U').toUpperCase();

      const meta = document.createElement('span');
      meta.className = 'sb-profile-meta';
      const lbl = document.createElement('span');
      lbl.className = 'sb-profile-label';
      lbl.textContent = dispLabel;
      meta.appendChild(lbl);

      const subText = profileSubline(p, multi, profiles);
      if (subText) {
        const sub = document.createElement('span');
        sub.className = 'sb-profile-sub';
        sub.textContent = subText;
        meta.appendChild(sub);
      }

      const status = document.createElement('span');
      status.className = 'sb-profile-status';
      status.textContent = profileStatusCaption(p);
      meta.appendChild(status);

      const check = document.createElement('span');
      check.className = 'sb-profile-check';
      check.setAttribute('aria-hidden', 'true');
      check.textContent = p.active ? '✓' : '';
      check.hidden = !p.active;

      row.append(avatar, meta, check);
      row.addEventListener('click', () => {
        if (p.active) {
          closeAccountMenu(true);
          return;
        }
        void switchProfile(p.profile_id);
      });
      list.appendChild(row);
    }
    if (focusedProfileId) {
      for (const ch of list.children) {
        if (ch.dataset && ch.dataset.profileId === focusedProfileId) {
          focusSafe(ch);
          break;
        }
      }
    }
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
      if (copyFeedbackTimer) {
        clearTimeout(copyFeedbackTimer);
        copyFeedbackTimer = null;
      }
      copyFeedbackSeq += 1;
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
          ? isAutoGuestMode()
            ? t('guest.modeChip', null, 'Guest')
            : t('sb.account.temporaryAccessOnly', null, 'Temporary access only')
          : '';
      }
      const menuEmail = $('sb-account-menu-email');
      if (menuEmail) {
        menuEmail.textContent = '';
        menuEmail.hidden = true;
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
      menuEmail.hidden = !label;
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
      switchBtn.disabled = switchInFlight || signOutBusy || profileSwitchBusy || profileSwitchPreflight;
    }
    const signOutBtn = $('sb-signout-btn');
    if (signOutBtn) {
      signOutBtn.textContent = t('sb.account.signOut', null, 'Sign out…');
      signOutBtn.disabled = switchInFlight || signOutBusy || profileSwitchBusy || profileSwitchPreflight;
    }
    renderSidebarProfiles();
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
    const who = signOutAccountLabel || accountDisplayLabel();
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
              { n: signOutInviteCount, account: who },
              'This disconnects your account and ends ' +
                signOutInviteCount +
                ' guest invitation(s) on this device. Other saved accounts stay available.',
            )
          : t(
              'sb.signout.bodyNoInvites',
              { account: who },
              'This disconnects ' + who + ' and ends guest access on this device. Other saved accounts stay available.',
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

  function closeSignOutDialog(restoreFocus) {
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
    if (restoreFocus && signOutPriorFocus) {
      focusSafe(signOutPriorFocus);
    }
    signOutPriorFocus = null;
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

  function captureAccountMenuTrigger(fallbackEl) {
    const active = document.activeElement || null;
    const menu = $('sb-account-menu');
    const isMenuChild = Boolean(
      active &&
        ((menu && menu.contains && menu.contains(active)) ||
          active === $('sb-manage-profiles-btn') ||
          active === $('sb-switch-btn') ||
          active === $('sb-signout-btn') ||
          active === $('sb-add-account-btn') ||
          (active.classList && active.classList.contains && active.classList.contains('sb-profile-row'))),
    );
    if (!active || active === document.body || isMenuChild) {
      return $('sb-account-btn') || fallbackEl || null;
    }
    return active;
  }

  async function openSignOutDialog() {
    const capturedFocus = captureAccountMenuTrigger(null);
    closeAccountMenu();
    clearSidebarError();
    const modal = $('sb-signout-modal');
    const canSignOut = isPersonalSignedIn() || state.appMode === 'reauthRequired';
    if (!modal || !canSignOut) return;
    signOutPriorFocus = capturedFocus;
    const epochBefore = state.accountState ? state.accountState.auth_epoch : state.authEpoch;
    const deviceIdBefore = currentDeviceId();
    const serverUrlBefore = currentServerUrl();
    const generationBefore = currentConfigGeneration();
    const labelBefore = accountDisplayLabel();
    const inviteCount = await resolveActiveInviteCount();
    // Abort opening if identity changed while fetching invitation count.
    const epochNow = state.accountState ? state.accountState.auth_epoch : state.authEpoch;
    if (
      !(isPersonalSignedIn() || state.appMode === 'reauthRequired') ||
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
    focusSafe($('sb-signout-cancel'));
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
        key: null,
        params: null,
        fallback: formatGuiError(e, 'sign_out'),
      };
      paintSignOutModal();
      paintSidebarAccount();
    }
  }

  function findRejectedOrActiveProfile() {
    const profiles = getSavedProfiles();
    return (
      profiles.find((p) => p && (p.active || p.is_active)) ||
      profiles.find((p) => p && p.credential_state === 'reauthRequired') ||
      null
    );
  }

  async function resolveDeviceName(preferred, opts) {
    const isReauth = Boolean(opts && opts.reauth);
    const activeProf = findRejectedOrActiveProfile();
    const candidates = isReauth
      ? [
          preferred,
          activeProf && activeProf.device_name,
          state.status && state.status.device_name,
          state.deviceView && state.deviceView.status && state.deviceView.status.name,
          state.accountState && state.accountState.status && state.accountState.status.device_name,
        ]
      : [
          preferred,
          state.status && state.status.device_name,
          state.deviceView && state.deviceView.status && state.deviceView.status.name,
          state.accountState && state.accountState.status && state.accountState.status.device_name,
        ];
    for (const c of candidates) {
      if (typeof c === 'string' && c.trim()) return c.trim();
    }
    try {
      const def = await invoke('cmd_default_device_name');
      if (typeof def === 'string' && def.trim()) return def.trim();
    } catch (_) {
      /* fallback below */
    }
    if (activeProf && activeProf.device_name && String(activeProf.device_name).trim()) {
      return String(activeProf.device_name).trim();
    }
    for (const p of getSavedProfiles()) {
      if (p && p.device_name && String(p.device_name).trim()) {
        return String(p.device_name).trim();
      }
    }
    return 'this-device';
  }

  async function startSwitchAccount(opts) {
    if (switchInFlight || signOutBusy || profileSwitchBusy || profileSwitchPreflight) return null;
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
    paintSidebarAccount();
    const deviceName = await resolveDeviceName(opts && opts.deviceName, { reauth: false });
    if (mySeq !== switchSeq || switchCancelPending) {
      switchCancelPending = false;
      switchInFlight = false;
      activeSwitchOpId = null;
      localSwitchApproval = null;
      paintSidebarAccount();
      paintSidebarProgress();
      return null;
    }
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
      const parsedErr = parseGuiError(e);
      const isCancelled = (parsedErr && parsedErr.code === 'CANCELLED') || String(e || '').toLowerCase().includes('cancel');
      if (!isCancelled) {
        setSidebarError(formatGuiError(e, 'switch'));
      }
      throw e;
    }
  }

  async function startSignIn(opts) {
    if (switchInFlight || signOutBusy || profileSwitchBusy || profileSwitchPreflight) return null;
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
      kind: 'sign_in',
      userCode: '',
      verificationUrl: '',
      browserOpenFailed: false,
    };
    const isReauth = Boolean(opts && opts.reauth);
    const activeProf = isReauth ? findRejectedOrActiveProfile() : null;
    const rejectedServer =
      (activeProf && typeof activeProf.server_url === 'string' && activeProf.server_url.trim()) ||
      currentServerUrl() ||
      '';
    const server =
      (opts && typeof opts.server === 'string' && opts.server.trim()) ||
      (isReauth ? rejectedServer : getDefaultServerUrl()) ||
      '';
    paintSidebarAccount();
    const deviceName = await resolveDeviceName(opts && opts.deviceName, { reauth: isReauth });
    if (mySeq !== switchSeq || switchCancelPending) {
      switchCancelPending = false;
      switchInFlight = false;
      activeSwitchOpId = null;
      localSwitchApproval = null;
      paintSidebarAccount();
      paintSidebarProgress();
      return null;
    }
    let opId = null;
    try {
      const started = await invoke('cmd_login_start', { server, deviceName });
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
        kind: 'sign_in',
        userCode: (started && started.user_code) || '',
        verificationUrl: (started && (started.url || started.verification_url)) || '',
        browserOpenFailed: Boolean(started && (started.opened === false || started.browser_open_failed === true)),
      };
      paintSidebarProgress();
      const waitPayload = opId !== null ? { deviceName, opId } : { deviceName };
      const res = await invoke('cmd_login_wait', waitPayload);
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
      const parsedErr = parseGuiError(e);
      const isCancelled = (parsedErr && parsedErr.code === 'CANCELLED') || String(e || '').toLowerCase().includes('cancel');
      if (!isCancelled) {
        setSidebarError(formatGuiError(e, 'idle_signin'));
      }
      throw e;
    }
  }

  function getSwitchConfirmModal() {
    return $('sb-switch-confirm-modal') || (switchConfirmEls ? switchConfirmEls.modal : null);
  }

  function getSwitchConfirmPart(id, key) {
    return $(id) || (switchConfirmEls ? switchConfirmEls[key] : null);
  }

  function ensureSwitchConfirmModal() {
    let modal = getSwitchConfirmModal();
    if (!modal && typeof document.createElement === 'function' && document.body) {
      modal = document.createElement('div');
      modal.id = 'sb-switch-confirm-modal';
      modal.className = 'mh-modal-backdrop';
      modal.setAttribute('role', 'dialog');
      modal.setAttribute('aria-modal', 'true');
      modal.setAttribute('aria-labelledby', 'sb-switch-confirm-title');
      modal.hidden = true;

      const card = document.createElement('div');
      card.className = 'mh-modal-card card';

      const title = document.createElement('h3');
      title.id = 'sb-switch-confirm-title';
      title.className = 'mh-modal-title';

      const body = document.createElement('p');
      body.id = 'sb-switch-confirm-body';
      body.className = 'muted small mh-modal-body';

      const actions = document.createElement('div');
      actions.className = 'actions mh-modal-actions';

      const cancelBtn = document.createElement('button');
      cancelBtn.type = 'button';
      cancelBtn.id = 'sb-switch-confirm-cancel';
      cancelBtn.className = 'secondary';

      const confirmBtn = document.createElement('button');
      confirmBtn.type = 'button';
      confirmBtn.id = 'sb-switch-confirm-yes';
      confirmBtn.className = 'danger';

      actions.append(cancelBtn, confirmBtn);
      card.append(title, body, actions);
      modal.appendChild(card);
      document.body.appendChild(modal);
      switchConfirmEls = { modal, title, body, cancelBtn, confirmBtn };
    } else if (modal && !switchConfirmEls) {
      switchConfirmEls = {
        modal,
        title: $('sb-switch-confirm-title'),
        body: $('sb-switch-confirm-body'),
        cancelBtn: $('sb-switch-confirm-cancel'),
        confirmBtn: $('sb-switch-confirm-yes'),
      };
    }
    if (modal && modal.dataset && modal.dataset.mhWired !== '1') {
      modal.dataset.mhWired = '1';
      modal.addEventListener('click', (ev) => {
        if (ev && ev.target === modal) closeSwitchConfirmModal(true);
      });
      modal.addEventListener('keydown', (ev) => {
        if (!ev) return;
        if (ev.key === 'Tab') {
          trapModalFocus(modal, ev);
          if (typeof ev.stopPropagation === 'function') ev.stopPropagation();
        } else if (ev.key === 'Escape') {
          ev.preventDefault();
          if (typeof ev.stopPropagation === 'function') ev.stopPropagation();
          closeSwitchConfirmModal(true);
        }
      });
      const cancelBtn = getSwitchConfirmPart('sb-switch-confirm-cancel', 'cancelBtn');
      if (cancelBtn) {
        cancelBtn.addEventListener('click', () => closeSwitchConfirmModal(true));
      }
      const confirmBtn = getSwitchConfirmPart('sb-switch-confirm-yes', 'confirmBtn');
      if (confirmBtn) {
        confirmBtn.addEventListener('click', () => {
          const pending = pendingSwitchConfirm;
          pendingSwitchConfirm = null;
          const modalEl = getSwitchConfirmModal();
          if (modalEl) modalEl.hidden = true;
          switchConfirmPriorFocus = null;
          if (pending) pending.resolve(true);
        });
      }
    }
    return modal;
  }

  function paintSwitchConfirmModal() {
    const modal = getSwitchConfirmModal();
    if (!modal || modal.hidden) return;
    const title = getSwitchConfirmPart('sb-switch-confirm-title', 'title');
    if (title) title.textContent = t('switcher.switchConfirmTitle', null, 'Switch account?');
    const body = getSwitchConfirmPart('sb-switch-confirm-body', 'body');
    if (body) {
      body.textContent = t(
        'switcher.switchActiveSessions',
        null,
        'Switching accounts will end the current sessions on this device.',
      );
    }
    const cancelBtn = getSwitchConfirmPart('sb-switch-confirm-cancel', 'cancelBtn');
    if (cancelBtn) cancelBtn.textContent = t('common.cancel', null, 'Cancel');
    const confirmBtn = getSwitchConfirmPart('sb-switch-confirm-yes', 'confirmBtn');
    if (confirmBtn) confirmBtn.textContent = t('reauth.switchAccount', null, 'Switch Account');
  }

  function closeSwitchConfirmModal(restoreFocus) {
    const modal = getSwitchConfirmModal();
    if (modal) modal.hidden = true;
    const pending = pendingSwitchConfirm;
    pendingSwitchConfirm = null;
    const prior = switchConfirmPriorFocus;
    switchConfirmPriorFocus = null;
    if (restoreFocus && prior) focusSafe(prior);
    if (pending) pending.resolve(false);
  }

  function promptSwitchConfirm(priorFocus) {
    closeSwitchConfirmModal(false);
    const modal = ensureSwitchConfirmModal();
    if (!modal) return Promise.resolve(true);
    switchConfirmPriorFocus = priorFocus || null;
    modal.hidden = false;
    paintSwitchConfirmModal();
    const cancelBtn = getSwitchConfirmPart('sb-switch-confirm-cancel', 'cancelBtn') || focusableIn(modal)[0];
    focusSafe(cancelBtn);
    return new Promise((resolve) => {
      pendingSwitchConfirm = { resolve };
    });
  }

  async function executeSwitchProfile(profileId, target, label, epochBefore) {
    profileSwitchBusy = true;
    setSidebarNotice('switcher.switchingTo', { account: label }, 'Switching to ' + label + '…');
    renderSidebarProfiles();
    try {
      const res = await invoke('cmd_profile_switch', { profileId, expectedEpoch: epochBefore });
      profileSwitchBusy = false;
      clearSidebarNotice();
      if (res && res.snapshot && typeof res.snapshot === 'object' && typeof res.snapshot.revision === 'number') {
        applyAuthSnapshot(res.snapshot);
      } else {
        const snap = await refreshAccountState();
        if (!snap) await pollStatus();
      }
      if (res && res.requires_browser_login) {
        const srv = (res.server_url || (target && target.server_url) || '').trim();
        const query = 'focus=login' + (srv ? '&server=' + encodeURIComponent(srv) : '');
        navigate('onboarding', query);
        setSidebarNotice(
          'err.profileNeedsSignin',
          { account: label },
          'Sign in with ' + label + ' to reconnect this profile.',
        );
      }
      paintSidebarAccount();
      return res;
    } catch (e) {
      profileSwitchBusy = false;
      clearSidebarNotice();
      const parsed = parseGuiError(e);
      if (parsed && parsed.code === 'PROFILE_NEEDS_SIGNIN') {
        const srv = (target && target.server_url) || '';
        const query = 'focus=login' + (srv ? '&server=' + encodeURIComponent(srv) : '');
        navigate('onboarding', query);
        setSidebarNotice(
          'err.profileNeedsSignin',
          { account: label },
          'Sign in with ' + label + ' to reconnect this profile.',
        );
        paintSidebarAccount();
        return null;
      }
      setSidebarError(formatGuiError(e, 'switch'));
      paintSidebarAccount();
      throw e;
    }
  }

  async function switchProfile(profileId) {
    if (!profileId || profileSwitchBusy || profileSwitchPreflight || switchInFlight || signOutBusy) {
      if (profileSwitchBusy || profileSwitchPreflight || switchInFlight || signOutBusy) {
        setSidebarError('err.profileBusy', null, 'Another account operation is already in progress. Try again shortly.');
      }
      return null;
    }
    const profiles = getSavedProfiles();
    const target = profiles.find((p) => p && p.profile_id === profileId) || null;
    const label = (target && (target.label || target.email || target.device_name)) || profileId;
    const profilesModalEl = $('sb-profiles-modal');
    const capturedTrigger =
      profilesModalPriorFocus && profilesModalEl && !profilesModalEl.hidden
        ? profilesModalPriorFocus
        : captureAccountMenuTrigger(null);
    closeAccountMenu();
    closeManageProfiles();
    clearSidebarError();

    const epochBefore = state.authEpoch;
    if (state.appMode === 'signedIn' || state.appMode === 'guest') {
      const preflightSeq = ++switchPreflightSeq;
      profileSwitchPreflight = true;
      renderSidebarProfiles();
      let sessions = [];
      try {
        const res = await invoke('cmd_rc_sessions');
        if (Array.isArray(res)) sessions = res;
      } catch (_) {
        sessions = [];
      } finally {
        if (preflightSeq === switchPreflightSeq) profileSwitchPreflight = false;
      }
      if (preflightSeq !== switchPreflightSeq || epochBefore !== state.authEpoch) {
        renderSidebarProfiles();
        return null;
      }
      if (sessions.length > 0) {
        const confirmed = await promptSwitchConfirm(capturedTrigger);
        if (!confirmed || epochBefore !== state.authEpoch) {
          renderSidebarProfiles();
          return null;
        }
      }
    }
    return executeSwitchProfile(profileId, target, label, epochBefore);
  }

  function clearProfileDeleteError() {
    const delErrEl = $('sb-profile-delete-error');
    if (delErrEl) {
      delErrEl.textContent = '';
      delErrEl.hidden = true;
    }
  }

  async function deleteProfile(profileId) {
    if (!profileId || profileDeleteBusy) return null;
    profileDeleteBusy = true;
    clearProfileDeleteError();
    renderManageProfilesModal();
    try {
      const res = await invoke('cmd_profile_delete', { profileId });
      profileDeleteBusy = false;
      pendingDeleteProfile = null;
      if (res && typeof res === 'object' && typeof res.revision === 'number') {
        applyAuthSnapshot(res);
      } else if (res && res.snapshot && typeof res.snapshot === 'object' && typeof res.snapshot.revision === 'number') {
        applyAuthSnapshot(res.snapshot);
      } else {
        state.savedProfiles = getSavedProfiles().filter((p) => p && p.profile_id !== profileId);
        await refreshAccountState();
      }
      renderManageProfilesModal();
      return res;
    } catch (e) {
      profileDeleteBusy = false;
      const errMsg = formatGuiError(e, 'profile_delete');
      const delErrEl = $('sb-profile-delete-error');
      if (delErrEl) {
        delErrEl.textContent = errMsg;
        delErrEl.hidden = false;
      } else {
        setSidebarError(errMsg);
      }
      renderManageProfilesModal();
      throw e;
    }
  }

  function closeManageProfiles(restoreFocus) {
    const modal = $('sb-profiles-modal');
    if (modal) modal.hidden = true;
    pendingDeleteProfile = null;
    clearProfileDeleteError();
    const confirmEl = $('sb-profile-delete-confirm');
    if (confirmEl) confirmEl.hidden = true;
    if (restoreFocus && profilesModalPriorFocus) {
      focusSafe(profilesModalPriorFocus);
    }
    profilesModalPriorFocus = null;
  }

  function renderManageProfilesModal() {
    const modal = $('sb-profiles-modal');
    if (!modal || modal.hidden) return;
    const profiles = getSavedProfiles();
    const listEl =
      $('sb-profiles-modal-list') ||
      (modal.querySelector && modal.querySelector('.sb-profiles-modal-list')) ||
      (() => {
        const card = modal.querySelector ? modal.querySelector('.mh-modal-card, .card') || modal : modal;
        const d = document.createElement('div');
        d.id = 'sb-profiles-modal-list';
        d.className = 'sb-profiles-modal-list';
        card.appendChild(d);
        return d;
      })();
    listEl.replaceChildren();

    const modalEmpty = $('sb-profiles-modal-empty');
    if (modalEmpty) {
      modalEmpty.hidden = profiles.length > 0;
    }
    if (!profiles.length) {
      if (!modalEmpty) {
        const empty = document.createElement('p');
        empty.className = 'muted small';
        empty.textContent = t('switcher.noSaved', null, 'No saved accounts on this device.');
        listEl.appendChild(empty);
      }
    } else {
      const multi = profiles.length > 1;
      for (const p of profiles) {
        const row = document.createElement('div');
        row.className = 'sb-manage-profile-row' + (p.active ? ' is-active' : '');
        row.dataset.profileId = p.profile_id || '';

        const info = document.createElement('div');
        info.className = 'sb-manage-profile-info';
        const name = document.createElement('strong');
        const dispLabel = (p.label || p.email || p.device_name || p.profile_id || 'Account').trim();
        name.textContent = dispLabel;
        info.appendChild(name);

        const sub = document.createElement('div');
        sub.className = 'muted small';
        const subline = profileSubline(p, multi);
        const cap = profileStatusCaption(p);
        sub.textContent = subline ? subline + ' · ' + cap : cap;
        info.appendChild(sub);

        const actions = document.createElement('div');
        actions.className = 'actions';
        if (p.active) {
          const badge = document.createElement('span');
          badge.className = 'chip chip-ok';
          badge.textContent = t('switcher.active', null, 'Active account');
          actions.appendChild(badge);
        } else {
          const switchBtn = document.createElement('button');
          switchBtn.type = 'button';
          switchBtn.className = 'sm';
          switchBtn.textContent = t('sb.account.switch', null, 'Switch account…');
          switchBtn.disabled = profileDeleteBusy || profileSwitchBusy;
          switchBtn.addEventListener('click', () => void switchProfile(p.profile_id));

          const delBtn = document.createElement('button');
          delBtn.type = 'button';
          delBtn.className = 'sm danger';
          delBtn.textContent = t('switcher.deleteAction', null, 'Delete');
          delBtn.disabled = profileDeleteBusy || profileSwitchBusy;
          delBtn.addEventListener('click', () => {
            clearProfileDeleteError();
            pendingDeleteProfile = p;
            renderManageProfilesModal();
            const confirmWrap = $('sb-profile-delete-confirm');
            const cancelConfirmBtn =
              $('sb-profile-delete-cancel') ||
              (confirmWrap && confirmWrap.querySelector && confirmWrap.querySelector('button[data-cancel], button:not(.danger)'));
            focusSafe(cancelConfirmBtn);
          });
          actions.append(switchBtn, delBtn);
        }
        row.append(info, actions);
        listEl.appendChild(row);
      }
    }

    let confirmBox = $('sb-profile-delete-confirm');
    if (!confirmBox) {
      const card = modal.querySelector ? modal.querySelector('.mh-modal-card, .card') || modal : modal;
      confirmBox = document.createElement('div');
      confirmBox.id = 'sb-profile-delete-confirm';
      confirmBox.className = 'banner banner-warn';
      confirmBox.hidden = true;
      card.appendChild(confirmBox);
    }
    const existingConfirmBtn =
      confirmBox.querySelector &&
      confirmBox.querySelector('#sb-profile-delete-confirm-btn, #sb-profile-delete-yes');
    if (existingConfirmBtn) {
      const existingCancelBtn =
        (confirmBox.querySelector && confirmBox.querySelector('#sb-profile-delete-cancel')) ||
        $('sb-profile-delete-cancel');
      if (existingConfirmBtn.dataset.mhWired !== '1') {
        existingConfirmBtn.dataset.mhWired = '1';
        existingConfirmBtn.addEventListener('click', () => {
          if (pendingDeleteProfile) void deleteProfile(pendingDeleteProfile.profile_id).catch(() => {});
        });
      }
      if (existingCancelBtn && existingCancelBtn.dataset.mhWired !== '1') {
        existingCancelBtn.dataset.mhWired = '1';
        existingCancelBtn.addEventListener('click', () => {
          if (profileDeleteBusy) return;
          pendingDeleteProfile = null;
          clearProfileDeleteError();
          renderManageProfilesModal();
        });
      }
      if (pendingDeleteProfile) {
        const acctLabel =
          pendingDeleteProfile.label ||
          pendingDeleteProfile.email ||
          pendingDeleteProfile.device_name ||
          pendingDeleteProfile.profile_id;
        confirmBox.hidden = false;
        const bodyEl =
          (confirmBox.querySelector && confirmBox.querySelector('#sb-profile-delete-body, #sb-profile-delete-text')) ||
          $('sb-profile-delete-body') ||
          $('sb-profile-delete-text');
        if (bodyEl) {
          bodyEl.textContent = t(
            'switcher.deleteBody',
            { account: acctLabel },
            'Remove ' + acctLabel + ' from this device? You can sign in again later.',
          );
        }
        existingConfirmBtn.disabled = profileDeleteBusy;
        if (existingCancelBtn) existingCancelBtn.disabled = profileDeleteBusy;
      } else {
        confirmBox.hidden = true;
      }
    } else if (pendingDeleteProfile) {
      const acctLabel =
        pendingDeleteProfile.label ||
        pendingDeleteProfile.email ||
        pendingDeleteProfile.device_name ||
        pendingDeleteProfile.profile_id;
      confirmBox.hidden = false;
      confirmBox.replaceChildren();
      const title = document.createElement('strong');
      title.textContent = t('switcher.deleteTitle', null, 'Delete Saved Profile');
      const body = document.createElement('p');
      body.className = 'small';
      body.style.margin = '4px 0 8px';
      body.textContent = t(
        'switcher.deleteBody',
        { account: acctLabel },
        'Remove ' + acctLabel + ' from this device? You can sign in again later.',
      );
      const row = document.createElement('div');
      row.className = 'actions';
      row.style.marginTop = '0';
      const cancelBtn = document.createElement('button');
      cancelBtn.type = 'button';
      cancelBtn.id = 'sb-profile-delete-cancel';
      cancelBtn.dataset.cancel = '1';
      cancelBtn.textContent = t('common.cancel', null, 'Cancel');
      cancelBtn.disabled = profileDeleteBusy;
      cancelBtn.addEventListener('click', () => {
        if (profileDeleteBusy) return;
        pendingDeleteProfile = null;
        clearProfileDeleteError();
        renderManageProfilesModal();
      });
      const confirmDelBtn = document.createElement('button');
      confirmDelBtn.type = 'button';
      confirmDelBtn.id = 'sb-profile-delete-yes';
      confirmDelBtn.className = 'danger';
      confirmDelBtn.textContent = t('switcher.deleteConfirm', null, 'Delete');
      confirmDelBtn.disabled = profileDeleteBusy;
      confirmDelBtn.addEventListener('click', () => {
        if (pendingDeleteProfile) void deleteProfile(pendingDeleteProfile.profile_id).catch(() => {});
      });
      row.append(cancelBtn, confirmDelBtn);
      confirmBox.append(title, body, row);
    } else {
      confirmBox.hidden = true;
      confirmBox.replaceChildren();
    }

    const closeBtn =
      $('sb-profiles-close-btn') ||
      $('sb-profiles-close') ||
      (modal.querySelector && modal.querySelector('[data-close], .sb-profiles-close'));
    if (closeBtn) {
      closeBtn.textContent = t('switcher.close', null, 'Done');
      closeBtn.disabled = profileDeleteBusy;
      if (closeBtn.dataset && closeBtn.dataset.mhWired !== '1') {
        closeBtn.dataset.mhWired = '1';
        closeBtn.addEventListener('click', (ev) => {
          if (ev && typeof ev.stopPropagation === 'function') ev.stopPropagation();
          if (!profileDeleteBusy) closeManageProfiles(true);
        });
      }
    }
  }

  function openManageProfiles() {
    const capturedFocus = captureAccountMenuTrigger(null);
    closeAccountMenu();
    const modal = $('sb-profiles-modal');
    if (!modal) return;
    profilesModalPriorFocus = capturedFocus;
    pendingDeleteProfile = null;
    clearProfileDeleteError();
    modal.hidden = false;
    renderManageProfilesModal();
    const items = focusableIn(modal);
    if (items.length) focusSafe(items[0]);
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
        if (accountMenu.hidden) openAccountMenu(false);
        else closeAccountMenu(false);
      });
      accountBtn.addEventListener('keydown', (ev) => {
        if (!ev) return;
        if (ev.key === 'Enter' || ev.key === ' ' || ev.key === 'ArrowDown') {
          ev.preventDefault();
          openAccountMenu(true);
        } else if (ev.key === 'Escape' && !accountMenu.hidden) {
          ev.preventDefault();
          closeAccountMenu(true);
        }
      });
      accountMenu.addEventListener('keydown', (ev) => {
        if (!ev) return;
        const items = focusableIn(accountMenu);
        if (ev.key === 'Escape') {
          ev.preventDefault();
          ev.stopPropagation();
          closeAccountMenu(true);
          return;
        }
        if (ev.key === 'Tab') {
          ev.preventDefault();
          closeAccountMenu(true);
          return;
        }
        if (!items.length) return;
        const idx = items.indexOf(document.activeElement);
        if (ev.key === 'ArrowDown') {
          ev.preventDefault();
          focusSafe(items[(idx + 1 + items.length) % items.length]);
        } else if (ev.key === 'ArrowUp') {
          ev.preventDefault();
          focusSafe(items[(idx - 1 + items.length) % items.length]);
        } else if (ev.key === 'Home') {
          ev.preventDefault();
          focusSafe(items[0]);
        } else if (ev.key === 'End') {
          ev.preventDefault();
          focusSafe(items[items.length - 1]);
        }
      });
    }
    const switchBtn = $('sb-switch-btn');
    if (switchBtn) {
      switchBtn.addEventListener('click', () => {
        void startSwitchAccount().catch(() => {});
      });
    }
    const addAccountBtn = $('sb-add-account-btn');
    if (addAccountBtn && addAccountBtn !== switchBtn) {
      addAccountBtn.addEventListener('click', () => {
        void startSwitchAccount().catch(() => {});
      });
    }
    const manageProfilesBtn = $('sb-manage-profiles-btn');
    if (manageProfilesBtn) {
      manageProfilesBtn.addEventListener('click', () => openManageProfiles());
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
    const handleCopyApproval = async (field, feedbackKey, feedbackFallback) => {
      const approval = activePendingApproval();
      const value = approval && approval[field];
      if (!value) return;
      const epochBefore = state.authEpoch;
      const seqBefore = switchSeq;
      const opIdBefore = normalizeOpId(approval.opId) ?? normalizeOpId(activeSwitchOpId);
      const copyGen = ++copyFeedbackSeq;
      const ok = await copyText(value);
      const cur = activePendingApproval();
      const curOpId = normalizeOpId(cur && cur.opId) ?? normalizeOpId(activeSwitchOpId);
      if (
        !cur ||
        epochBefore !== state.authEpoch ||
        seqBefore !== switchSeq ||
        curOpId !== opIdBefore ||
        copyGen !== copyFeedbackSeq
      ) {
        return;
      }
      copyFeedbackState = ok
        ? { key: feedbackKey, fallback: feedbackFallback }
        : { key: 'ob.login.copyFailed', fallback: 'Could not copy to clipboard.' };
      paintSidebarProgress();
      if (copyFeedbackTimer) clearTimeout(copyFeedbackTimer);
      copyFeedbackTimer = setTimeout(() => {
        copyFeedbackTimer = null;
        const nowCur = activePendingApproval();
        const nowOpId = normalizeOpId(nowCur && nowCur.opId) ?? normalizeOpId(activeSwitchOpId);
        if (
          !nowCur ||
          epochBefore !== state.authEpoch ||
          seqBefore !== switchSeq ||
          nowOpId !== opIdBefore ||
          copyGen !== copyFeedbackSeq
        ) {
          return;
        }
        copyFeedbackState = null;
        paintSidebarProgress();
      }, 3000);
    };
    const copyUrlBtn = $('sb-approval-copy-url');
    if (copyUrlBtn) {
      copyUrlBtn.addEventListener('click', () =>
        void handleCopyApproval('verificationUrl', 'ob.login.copiedUrl', 'Link copied.'),
      );
    }
    const copyCodeBtn = $('sb-approval-copy-code');
    if (copyCodeBtn) {
      copyCodeBtn.addEventListener('click', () =>
        void handleCopyApproval('userCode', 'ob.login.copiedCode', 'Code copied.'),
      );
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
        if (!signOutBusy) closeSignOutDialog(true);
      });
    }
    const manageInvBtn = $('sb-signout-manage-invites');
    if (manageInvBtn) {
      manageInvBtn.addEventListener('click', () => {
        if (signOutBusy) return;
        closeSignOutDialog(false);
        navigate('onboarding', 'focus=held');
      });
    }
    const modal = $('sb-signout-modal');
    if (modal) {
      modal.addEventListener('click', (ev) => {
        if (ev && ev.target === modal && !signOutBusy) closeSignOutDialog(true);
      });
      modal.addEventListener('keydown', (ev) => {
        if (ev && ev.key === 'Tab') {
          trapModalFocus(modal, ev);
          if (typeof ev.stopPropagation === 'function') ev.stopPropagation();
        }
      });
    }
    const profilesModal = $('sb-profiles-modal');
    if (profilesModal) {
      const profilesCloseBtn =
        $('sb-profiles-close-btn') ||
        $('sb-profiles-close') ||
        (profilesModal.querySelector && profilesModal.querySelector('[data-close], .sb-profiles-close'));
      if (profilesCloseBtn && profilesCloseBtn.dataset && profilesCloseBtn.dataset.mhWired !== '1') {
        profilesCloseBtn.dataset.mhWired = '1';
        profilesCloseBtn.addEventListener('click', (ev) => {
          if (ev && typeof ev.stopPropagation === 'function') ev.stopPropagation();
          if (!profileDeleteBusy) closeManageProfiles(true);
        });
      }
      profilesModal.addEventListener('click', (ev) => {
        if (profileDeleteBusy) return;
        if (ev && ev.target === profilesModal) closeManageProfiles(true);
        const target = ev && ev.target;
        if (
          target &&
          typeof target.closest === 'function' &&
          target.closest('#sb-profiles-close-btn, #sb-profiles-close, #sb-profiles-close-x, [data-close], .sb-profiles-close')
        ) {
          closeManageProfiles(true);
        }
      });
      profilesModal.addEventListener('keydown', (ev) => {
        if (ev && ev.key === 'Tab') {
          trapModalFocus(profilesModal, ev);
          if (typeof ev.stopPropagation === 'function') ev.stopPropagation();
        }
      });
    }
    const connInd = $('conn-indicator');
    if (connInd) {
      const handleReauthClick = () => {
        if (state.appMode !== 'reauthRequired') return;
        navigate('overview');
        const target = $('ov-reauth-signin-btn') || $('ov-attention-reenroll');
        focusSafe(target);
      };
      connInd.addEventListener('click', handleReauthClick);
      connInd.addEventListener('keydown', (ev) => {
        if (state.appMode !== 'reauthRequired' || !ev) return;
        if (ev.key === 'Enter' || ev.key === ' ') {
          ev.preventDefault();
          handleReauthClick();
        }
      });
    }
    document.addEventListener('click', (ev) => {
      const target = ev && ev.target;
      if (
        accountMenu &&
        !accountMenu.hidden &&
        (!target || typeof target.closest !== 'function' || !target.closest('#sb-account-wrap'))
      ) {
        closeAccountMenu(false);
      }
    });
    document.addEventListener('keydown', (ev) => {
      if (!ev) return;
      const switchConfirmModal = getSwitchConfirmModal();
      if (ev.key === 'Tab') {
        if (switchConfirmModal && !switchConfirmModal.hidden) {
          trapModalFocus(switchConfirmModal, ev);
          return;
        }
        if (modal && !modal.hidden) {
          trapModalFocus(modal, ev);
          return;
        }
        if (profilesModal && !profilesModal.hidden) {
          trapModalFocus(profilesModal, ev);
          return;
        }
      }
      if (ev.key === 'Escape') {
        if (switchConfirmModal && !switchConfirmModal.hidden) {
          closeSwitchConfirmModal(true);
          return;
        }
        if (accountMenu && !accountMenu.hidden) {
          closeAccountMenu(true);
        }
        if (modal && !modal.hidden && !signOutBusy) {
          closeSignOutDialog(true);
        }
        if (profilesModal && !profilesModal.hidden && !profileDeleteBusy) {
          if (pendingDeleteProfile) {
            pendingDeleteProfile = null;
            clearProfileDeleteError();
            renderManageProfilesModal();
          } else {
            closeManageProfiles(true);
          }
        }
      }
    });
  }

  function formatDisplayVersion(raw) {
    const s = String(raw || '').trim().replace(/^(?:agent-)?v/i, '');
    if (!s) return '';
    if (/^[1-9]\d*\.0\.0$/.test(s)) return s.slice(0, s.indexOf('.'));
    if (/^[1-9]\d*\.[1-9]\d*\.0$/.test(s)) return s.slice(0, s.lastIndexOf('.'));
    return s;
  }

  function paintChrome() {
    const s = state.status;
    if (s && s.agent_version) {
      setText('brand-version', 'v' + formatDisplayVersion(s.agent_version));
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

  function handleProfileRequiresSignin(payload) {
    const pid = payload && payload.profile_id ? String(payload.profile_id) : '';
    const target = pid ? getSavedProfiles().find((p) => p && p.profile_id === pid) || null : null;
    const srv = String(
      (payload && payload.server_url) || (target && target.server_url) || '',
    ).trim();
    const account =
      String(
        (payload && (payload.account || payload.label || payload.email)) ||
          (target && (target.label || target.email || target.device_name)) ||
          '',
      ).trim() || t('sb.account.signedInFallback', null, 'your account');
    const query = 'focus=login' + (srv ? '&server=' + encodeURIComponent(srv) : '');
    navigate('onboarding', query);
    setSidebarNotice(
      'err.profileNeedsSignin',
      { account },
      'Sign in with ' + account + ' to reconnect this profile.',
    );
  }

  function applyWindowIntent(intent) {
    if (!intent || typeof intent !== 'object') return;
    const rev = typeof intent.state_revision === 'number' ? intent.state_revision : 0;
    if (rev > 0 && rev <= lastAppliedWindowIntentRev) return;
    if (rev > 0) lastAppliedWindowIntentRev = rev;

    if (typeof intent.route === 'string' && intent.route.trim()) {
      const raw = intent.route.trim().replace(/^#/, '').replace(/^\//, '');
      const qIdx = raw.indexOf('?');
      const view = qIdx >= 0 ? raw.slice(0, qIdx) : raw;
      const query = qIdx >= 0 ? raw.slice(qIdx + 1) : '';
      if (VIEWS.includes(view)) {
        navigate(view, query);
      }
    }

    const actions = Array.isArray(intent.actions) ? intent.actions : [];
    for (const action of actions) {
      if (!action || typeof action !== 'object') continue;
      if (action.kind === 'open_manage_profiles') {
        openManageProfiles();
      } else if (action.kind === 'update_check_result') {
        window.__meshharbor_check_update_result = action.payload;
        if (typeof window.dispatchEvent === 'function' && typeof Event === 'function') {
          window.dispatchEvent(new Event('meshharbor-update-check'));
        }
      } else if (action.kind === 'recording_error') {
        const wire = String(action.wire_error || '');
        if (window.MeshHarborRecordings && typeof window.MeshHarborRecordings.showError === 'function') {
          window.MeshHarborRecordings.showError(wire);
        } else {
          window.__meshharbor_pending_recording_error = wire;
        }
      } else if (action.kind === 'profile_requires_signin') {
        handleProfileRequiresSignin(action);
      } else if (action.kind === 'consent_fallback') {
        if (typeof document !== 'undefined' && typeof document.dispatchEvent === 'function' && typeof CustomEvent === 'function') {
          document.dispatchEvent(new CustomEvent('meshharbor:consent-fallback'));
        }
      }
    }
  }

  async function notifyWindowReady() {
    try {
      const instanceId =
        typeof window !== 'undefined' && typeof window.__MH_MAIN_INSTANCE_ID__ === 'number'
          ? window.__MH_MAIN_INSTANCE_ID__
          : null;
      const delivery = await invoke('cmd_window_ready', { instanceId, docGen: DOCUMENT_GEN });
      if (delivery && typeof delivery === 'object') {
        applyWindowIntent(delivery);
      }
    } catch (e) {
      console.debug('cmd_window_ready unavailable', e);
    }
  }

  // P1-12: track dirty daemon domains while hidden so warm-restore reconciles
  // Settings / Overview / Recordings / VPN without polling while hidden.
  const pendingDaemonDomains = {
    status: false,
    vpn: false,
    sessions: false,
    config: false,
    update: false,
    reconnected: false,
  };

  function hasPendingDaemonDomains() {
    return (
      pendingDaemonDomains.status ||
      pendingDaemonDomains.vpn ||
      pendingDaemonDomains.sessions ||
      pendingDaemonDomains.config ||
      pendingDaemonDomains.update ||
      pendingDaemonDomains.reconnected
    );
  }

  function mergePendingDaemonDomains(payload) {
    if (!payload || typeof payload !== 'object') return;
    if (payload.reconnected) {
      pendingDaemonDomains.status = true;
      pendingDaemonDomains.vpn = true;
      pendingDaemonDomains.sessions = true;
      pendingDaemonDomains.config = true;
      pendingDaemonDomains.update = true;
      pendingDaemonDomains.reconnected = true;
      return;
    }
    if (payload.status) pendingDaemonDomains.status = true;
    if (payload.vpn) pendingDaemonDomains.vpn = true;
    if (payload.sessions) pendingDaemonDomains.sessions = true;
    if (payload.config) pendingDaemonDomains.config = true;
    if (payload.update) pendingDaemonDomains.update = true;
  }

  function drainPendingDaemonDomains() {
    const out = {
      status: pendingDaemonDomains.status,
      vpn: pendingDaemonDomains.vpn,
      sessions: pendingDaemonDomains.sessions,
      config: pendingDaemonDomains.config,
      update: pendingDaemonDomains.update,
      reconnected: pendingDaemonDomains.reconnected,
    };
    pendingDaemonDomains.status = false;
    pendingDaemonDomains.vpn = false;
    pendingDaemonDomains.sessions = false;
    pendingDaemonDomains.config = false;
    pendingDaemonDomains.update = false;
    pendingDaemonDomains.reconnected = false;
    return out;
  }

  function handleDaemonEvents(payload) {
    if (!payload || typeof payload !== 'object') return;
    mergePendingDaemonDomains(payload);
    if (isDocHidden()) return;
    const merged = drainPendingDaemonDomains();
    if (payload.revisions) merged.revisions = payload.revisions;
    if (merged.status || merged.config || merged.reconnected) {
      void pollStatus();
      void pollDeviceView();
    }
    document.dispatchEvent(new CustomEvent('meshharbor:daemon-events', { detail: merged }));
  }

  function flushPendingDaemonEventsOnShow() {
    if (isDocHidden() || !hasPendingDaemonDomains()) return;
    const merged = drainPendingDaemonDomains();
    document.dispatchEvent(new CustomEvent('meshharbor:daemon-events', { detail: merged }));
  }

  async function subscribeAuthEvents() {
    try {
      const evApi = window.__TAURI__ && window.__TAURI__.event;
      if (evApi && typeof evApi.listen === 'function') {
        await evApi.listen('meshharbor:auth-changed', (ev) => {
          const payload = ev && ev.payload !== undefined ? ev.payload : ev;
          applyAuthSnapshot(payload);
        });
        await evApi.listen('meshharbor:appearance', (ev) => {
          const payload = ev && ev.payload !== undefined ? ev.payload : ev;
          if (typeof payload === 'string') applyAppearance(payload);
          else if (payload && typeof payload.mode === 'string') applyAppearance(payload.mode);
        });
        await evApi.listen('meshharbor:profile-requires-signin', (ev) => {
          const payload = ev && ev.payload !== undefined ? ev.payload : ev;
          handleProfileRequiresSignin(payload);
        });
        await evApi.listen('meshharbor:window-intent', (ev) => {
          const payload = ev && ev.payload !== undefined ? ev.payload : ev;
          applyWindowIntent(payload);
        });
        await evApi.listen('meshharbor:daemon-events', (ev) => {
          const payload = ev && ev.payload !== undefined ? ev.payload : ev;
          handleDaemonEvents(payload);
        });
      }
    } catch (e) {
      console.debug('auth event subscription unavailable', e);
    }
  }

  async function initAppearance() {
    applyAppearance(state.appearance);
    try {
      const mode = await invoke('cmd_ui_appearance_get');
      if (typeof mode === 'string') applyAppearance(mode);
    } catch (e) {
      console.debug('cmd_ui_appearance_get unavailable', e);
    }
  }

  function isDocHidden() {
    return typeof document !== 'undefined' && (document.hidden === true || document.visibilityState === 'hidden');
  }

  function syncDocHiddenClass() {
    if (typeof document !== 'undefined' && document.documentElement && document.documentElement.classList) {
      document.documentElement.classList.toggle('mh-doc-hidden', isDocHidden());
    }
  }

  document.addEventListener('DOMContentLoaded', async () => {
    let statusPollTimer = null;
    let deviceViewPollTimer = null;

    function stopVisiblePolls() {
      if (statusPollTimer !== null) {
        clearInterval(statusPollTimer);
        statusPollTimer = null;
      }
      if (deviceViewPollTimer !== null) {
        clearInterval(deviceViewPollTimer);
        deviceViewPollTimer = null;
      }
    }

    function startVisiblePolls() {
      if (isDocHidden()) return;
      if (statusPollTimer === null) {
        statusPollTimer = setInterval(() => {
          if (!isDocHidden()) void pollStatus();
        }, 10000);
      }
      // Peers/carriers move quickly; 2 s over the local pipe is cheap while visible,
      // and completely disarmed while hidden in the tray (tray.rs has its own Rust poll).
      if (deviceViewPollTimer === null) {
        deviceViewPollTimer = setInterval(() => {
          if (!isDocHidden()) void pollDeviceView();
        }, 2000);
      }
    }

    syncDocHiddenClass();
    document.addEventListener('visibilitychange', () => {
      syncDocHiddenClass();
      if (isDocHidden()) {
        stopVisiblePolls();
      } else {
        if (state.accountState !== null) void refreshAccountState();
        void pollStatus();
        void pollDeviceView();
        flushPendingDaemonEventsOnShow();
        startVisiblePolls();
      }
    });
    syncAppModeDom();
    applyAppearance(state.appearance);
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
      paintSidebarAccount();
    });
    document.addEventListener('meshharbor:lang', () => {
      paintConnIndicator();
      paintSidebarAccount();
      paintSidebarProgress();
      paintSidebarNotice();
      paintSidebarError();
      paintSignOutModal();
      paintSwitchConfirmModal();
      renderManageProfilesModal();
    });

    // Subscribe to push auth/appearance/window-intent events BEFORE initial
    // fetches so no transition racing with startup is ever missed.
    await subscribeAuthEvents();
    void notifyWindowReady();
    void initAppearance();
    void initDefaultServerUrl();

    void (async () => {
      const snap = await refreshAccountState();
      if (!snap) void pollStatus();
      void pollDeviceView();
    })();
    startVisiblePolls();
  });

  return {
    invoke,
    $,
    show,
    hide,
    setText,
    fmtBytes,
    fmtRelative,
    fmtLocaleDateTime,
    on,
    get(key) {
      if (key === 'auth') return state.accountState;
      return state[key];
    },
    appMode: () => state.appMode,
    savedProfiles: getSavedProfiles,
    profileSubline,
    resolveDeviceName,
    formatDisplayVersion,
    parseGuiError,
    formatGuiError,
    hasLeakyRawError,
    setAppearance,
    validateDefaultServerUrl,
    getDefaultServerUrl,
    setDefaultServerUrl,
    switchProfile,
    deleteProfile,
    openManageProfiles,
    applyWindowIntent,
    setLifecycleLease,
    reportRoute,
    documentGen: () => DOCUMENT_GEN,
    startSignIn,
    isPersonalSignedIn,
    isInvitedOnly,
    isGuestMode,
    hasActiveInvitations,
    isAutoGuestMode,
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
