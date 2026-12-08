// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
/*
 * App shell: shared helpers + central pollers + the hash router.
 *
 * No bundler — Tauri 2 serves these files directly (frontendDist points
 * at this folder). Pure ES2020. `window.__TAURI__.core.invoke` is
 * exposed because tauri.conf.json has `withGlobalTauri: true`.
 *
 * Views are sections of index.html (`#view-<name>`), one visible at a
 * time. Routes are `#/overview`, `#/devices`, `#/tunnels`, `#/recordings`,
 * `#/settings`, `#/onboarding`, `#/welcome`; tray.rs navigates by evaluating
 * `location.hash`. FR-84 D6: the view the app was LAUNCHED on (`--view=`,
 * `--first-run`, a first run's Welcome) comes from `cmd_launch_intent`, read
 * once before the first route is applied — an eval from Rust during setup can
 * run before this page exists and be lost.
 *
 * Central pollers (one LocalAPI/status source instead of one per view):
 *   - `cmd_status` every 10 s      → store key `status`
 *   - `cmd_device_view` every 2 s  → store key `deviceView`
 * View files subscribe via `MeshHarbor.on(key, cb)` and re-render; per-view
 * data (routes/flows) stays in the view file, gated on visibility.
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

  /* ── store + pollers ────────────────────────────────────────────── */

  const state = { status: null, deviceView: null };
  const listeners = { status: [], deviceView: [] };

  function on(key, cb) {
    listeners[key].push(cb);
    if (state[key] !== null) {
      try { cb(state[key]); } catch (e) { console.error(e); }
    }
  }

  function emit(key, value) {
    state[key] = value;
    for (const cb of listeners[key]) {
      try { cb(value); } catch (e) { console.error('view render failed', e); }
    }
  }

  async function pollStatus() {
    try { emit('status', await invoke('cmd_status')); }
    catch (e) { console.error('cmd_status failed', e); }
  }

  async function pollDeviceView() {
    try { emit('deviceView', await invoke('cmd_device_view')); }
    catch (e) { console.error('cmd_device_view failed', e); }
  }

  /* ── router ─────────────────────────────────────────────────────── */

  const VIEWS = ['overview', 'devices', 'gpu', 'account', 'tunnels', 'recordings', 'settings', 'onboarding', 'welcome'];
  // The pre-overhaul front was one page per file and tray.rs navigated by
  // filename hash; map those so any stale caller still lands somewhere sane.
  const LEGACY = {
    '#index.html': 'overview',
    '#enrollment.html': 'onboarding',
    '#settings.html': 'settings',
  };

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
    const qs = query ? '?' + query : '';
    const target = '#/' + view + qs;
    if (window.location.hash === target) applyRoute();
    else window.location.hash = target;
  }

  function applyRoute() {
    const view = currentView();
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

  /* ── sidebar chrome ─────────────────────────────────────────────── */

  function paintConnIndicator() {
    const dot = $('conn-dot');
    const label = $('conn-label');
    if (!dot || !label) return;
    const s = state.status;
    const dv = state.deviceView;
    // Before the device has ever signed in or accepted an invitation, showing
    // "Service offline" or "Server unreachable" misleads the user into thinking
    // the app or network is broken. Show a calm neutral "Not signed in" state.
    if (s && !s.enrolled && (!dv || !dv.available || !(dv.status && dv.status.connected))) {
      dot.className = 'dot dot-off';
      label.textContent = t('conn.notSignedIn', null, 'Not signed in');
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
      label.textContent = t('conn.inviteConnectedPrimaryOff', null, 'Invite active · primary offline');
    } else if (anyOrgConnected) {
      dot.className = 'dot dot-warn';
      label.textContent = t('conn.partialConnected', null, 'Partially connected');
    } else {
      dot.className = 'dot dot-warn';
      label.textContent = t('conn.serverUnreachable', null, 'Server unreachable');
    }
  }

  function isInvitedOnly(s, dv) {
    const st = s !== undefined ? s : state.status;
    if (st && typeof st.personal_enrolled === 'boolean') {
      return !!(st.enrolled && !st.personal_enrolled);
    }
    const view = dv !== undefined ? dv : state.deviceView;
    const node = view && view.status;
    if (node) {
      if (node.personal_enrolled === false) return true;
      if (Array.isArray(node.orgs) && node.orgs.some((o) => o.primary && o.temporary)) {
        return true;
      }
    }
    return false;
  }

  function paintNavVisibility() {
    const invitedOnly = isInvitedOnly();
    const devNav = document.querySelector('#nav a[data-view="devices"]');
    if (devNav) devNav.hidden = invitedOnly;
    const gpuNav = document.querySelector('#nav a[data-view="gpu"]');
    if (gpuNav) gpuNav.hidden = invitedOnly;
    const s = state.status;
    const onboardNav = document.querySelector('#nav a[data-view="onboarding"]');
    if (onboardNav && s) {
      onboardNav.classList.toggle('nav-onboard', !s.enrolled || invitedOnly);
    }
  }

  function paintChrome() {
    const s = state.status;
    if (s) {
      setText('brand-version', 'v' + s.agent_version);
    }
    paintNavVisibility();
    paintConnIndicator();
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

  document.addEventListener('DOMContentLoaded', async () => {
    window.addEventListener('hashchange', applyRoute);
    await applyLaunchIntent();
    applyRoute();

    on('status', paintChrome);
    on('deviceView', () => {
      paintNavVisibility();
      paintConnIndicator();
    });
    document.addEventListener('meshharbor:lang', paintConnIndicator);

    void pollStatus();
    void pollDeviceView();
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
    get(key) { return state[key]; },
    isInvitedOnly,
    navigate,
    currentView,
    currentQuery,
    refreshStatus: pollStatus,
    // FR-84 D6 — the Welcome's "waiting for an address" loop asks for a fresh
    // device view instead of waiting out the 2 s poll.
    refreshDeviceView: pollDeviceView,
  };
})();
