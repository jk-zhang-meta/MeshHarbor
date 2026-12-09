// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//
// Headless verification of invited-only isolation and multi-org temporary-org
// filtering across app.js, onboarding.js, overview.js, devices.js, and gpu.js.
'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const frontDir = path.join(__dirname, '../src/front');

class FakeClassList {
  constructor(el) {
    this.el = el;
    this.set = new Set();
  }
  add(...names) {
    for (const n of names) if (n) this.set.add(n);
    this.el._syncClassName();
  }
  remove(...names) {
    for (const n of names) this.set.delete(n);
    this.el._syncClassName();
  }
  toggle(name, force) {
    if (force === undefined) {
      if (this.set.has(name)) {
        this.set.delete(name);
        this.el._syncClassName();
        return false;
      }
      this.set.add(name);
      this.el._syncClassName();
      return true;
    }
    if (force) this.set.add(name);
    else this.set.delete(name);
    this.el._syncClassName();
    return Boolean(force);
  }
  contains(name) {
    return this.set.has(name);
  }
}

class FakeElement {
  constructor(tag, id) {
    this.tagName = String(tag || 'div').toUpperCase();
    this.id = id || '';
    this.hidden = false;
    this.disabled = false;
    this.checked = false;
    this.value = '';
    this.textContent = '';
    this.style = {};
    this.dataset = {};
    this.attrs = {};
    this.children = [];
    this.events = {};
    this.classList = new FakeClassList(this);
    this._className = '';
  }
  _syncClassName() {
    this._className = [...this.classList.set].join(' ');
  }
  get className() {
    return this._className;
  }
  set className(val) {
    this._className = String(val || '');
    this.classList.set = new Set(this._className.split(/\s+/).filter(Boolean));
  }
  getAttribute(k) {
    if (k === 'class') return this._className;
    return Object.prototype.hasOwnProperty.call(this.attrs, k) ? this.attrs[k] : null;
  }
  setAttribute(k, v) {
    if (k === 'class') this.className = v;
    else this.attrs[k] = String(v);
  }
  removeAttribute(k) {
    delete this.attrs[k];
  }
  append(...nodes) {
    for (const n of nodes) this.children.push(n);
  }
  appendChild(node) {
    this.children.push(node);
    return node;
  }
  replaceChildren(...nodes) {
    this.children = [...nodes];
  }
  addEventListener(name, fn) {
    (this.events[name] = this.events[name] || []).push(fn);
  }
  click() {
    for (const fn of this.events.click || []) fn({ target: this, preventDefault() {} });
  }
  matches() {
    return false;
  }
  querySelector() {
    return null;
  }
  querySelectorAll() {
    return [];
  }
  closest() {
    return null;
  }
}

function findButtons(root, out = []) {
  for (const ch of root.children || []) {
    if (ch instanceof FakeElement) {
      if (ch.tagName === 'BUTTON') out.push(ch);
      findButtons(ch, out);
    }
  }
  return out;
}

function collectText(root) {
  if (!root) return '';
  let s = String(root.textContent || '');
  for (const c of root.children || []) {
    if (typeof c === 'string') s += ' ' + c;
    else s += ' ' + collectText(c);
  }
  return s;
}

function createHarness(invokeHandler, initialHash) {
  const byId = new Map();
  const docEvents = {};
  const winEvents = {};
  const navLinks = {};
  for (const v of ['overview', 'devices', 'gpu', 'account', 'tunnels', 'recordings', 'settings', 'onboarding']) {
    const a = new FakeElement('a');
    a.dataset.view = v;
    navLinks[v] = a;
  }

  function ensureId(id, tag = 'div') {
    if (!byId.has(id)) byId.set(id, new FakeElement(tag, id));
    return byId.get(id);
  }

  // Seed core IDs touched by app/onboarding/overview/devices/gpu.
  for (const id of [
    'brand-version', 'conn-dot', 'conn-label',
    'login-card', 'login-reenroll-note', 'login-device-name-field', 'device-name',
    'btn-login', 'login-pending', 'enroll-result',
    'join-card', 'join-code', 'join-device-name', 'join-feedback',
    'btn-join', 'join-pending', 'join-preview', 'join-progress',
    'held-card', 'held-invitations', 'refresh-invitations',
    'ov-not-enrolled', 'ov-invited-only', 'ov-btn-signin-own', 'ov-attention',
    'ov-attention-msg', 'ov-attention-path', 'ov-attention-reenroll', 'ov-attention-retire',
    'ov-invites-card', 'ov-invites-list', 'ov-invites-chip', 'ov-invites-manage',
    'ov-enrolled-chip', 'ov-server', 'ov-app-version', 'ov-service', 'ov-name',
    'ov-link', 'ov-daemon-version', 'ov-ip', 'ov-counts-label', 'ov-counts',
    'ov-dns-label', 'ov-dns', 'ov-open-web-actions', 'ov-btn-open-web',
    'ov-exit-card', 'ov-grant-system', 'ov-btn-grant-system', 'ov-btn-onboard',
    'ov-files-open', 'ov-files-change', 'ov-files-default',
    'btn-check-update', 'btn-apply-update', 'ov-update-banner-btn',
    'devices-unavailable', 'devices-invited-gate', 'dv-btn-signin-own', 'devices-content',
    'dv-org', 'dv-grid', 'dv-search', 'dv-page-size', 'dv-prev', 'dv-next',
    'dv-refresh', 'dv-cols-btn', 'dv-cols-dialog', 'dv-total', 'dv-pager-range',
    'dv-grid-status', 'dv-grid-error', 'dv-mesh-wrap', 'dv-mesh', 'dv-mesh-tip',
    'dv-mesh-legend', 'dv-mesh-controls', 'dv-mesh-note', 'dv-mesh-body', 'dv-mesh-meta',
    'gpu-head-actions', 'gpu-invited-gate', 'gpu-btn-signin-own', 'gpu-content',
    'gpu-live-toggle', 'gpu-live-wrap', 'gpu-btn-refresh', 'gpu-btn-open-web',
    'gpu-panel-fleet', 'gpu-panel-users', 'gpu-error', 'gpu-error-msg', 'gpu-updated',
    'gpu-hosts', 'gpu-empty', 'gpu-empty-title', 'gpu-empty-body', 'gpu-empty-reset',
    'gpu-summary', 'gpu-kpi-hosts', 'gpu-kpi-free', 'gpu-kpi-busy', 'gpu-kpi-held',
    'gpu-kpi-fault', 'gpu-kpi-fault-card', 'gpu-kpi-fault-sub',
  ]) {
    ensureId(id);
  }
  for (const v of ['overview', 'devices', 'gpu', 'account', 'tunnels', 'recordings', 'settings', 'onboarding', 'welcome']) {
    ensureId('view-' + v, 'section');
  }

  const location = { hash: initialHash || '#/overview' };
  const doc = {
    readyState: 'complete',
    hidden: false,
    visibilityState: 'visible',
    activeElement: null,
    documentElement: { clientWidth: 1280, clientHeight: 800 },
    getElementById: (id) => byId.get(id) || null,
    createElement: (tag) => new FakeElement(tag),
    createTextNode: (text) => ({ text }),
    querySelector: (sel) => {
      const m = /^#nav a\[data-view="([a-z]+)"\]$/.exec(sel);
      if (m) return navLinks[m[1]] || null;
      return null;
    },
    querySelectorAll: (sel) => {
      if (sel === '#nav a[data-view]') return Object.values(navLinks);
      return [];
    },
    addEventListener: (name, fn) => {
      (docEvents[name] = docEvents[name] || []).push(fn);
    },
    dispatchEvent: (ev) => {
      for (const fn of docEvents[ev.type] || []) fn(ev);
    },
  };

  const timers = [];
  const win = {
    document: doc,
    location,
    history: { replaceState(_s, _t, url) { location.hash = url; } },
    innerWidth: 1280,
    innerHeight: 800,
    __TAURI__: { core: { invoke: invokeHandler } },
    CustomEvent: class CustomEvent {
      constructor(type, init) {
        this.type = type;
        this.detail = init ? init.detail : undefined;
      }
    },
    Element: FakeElement,
    addEventListener: (name, fn) => {
      (winEvents[name] = winEvents[name] || []).push(fn);
    },
    dispatchEvent: (ev) => {
      for (const fn of winEvents[ev.type] || []) fn(ev);
    },
    setTimeout: (fn) => {
      const id = timers.length + 1;
      timers.push({ id, fn, cleared: false });
      return id;
    },
    clearTimeout: (id) => {
      const t = timers.find((x) => x.id === id);
      if (t) t.cleared = true;
    },
    setInterval: () => 9999,
    clearInterval: () => {},
    console,
    Date,
    Math,
    Set,
    Map,
    Array,
    Object,
    String,
    Number,
    Boolean,
    JSON,
    Promise,
    Error,
    RegExp,
    URLSearchParams,
    parseInt,
    isFinite,
    navigator: {},
  };
  win.window = win;
  win.globalThis = win;

  const ctx = vm.createContext(win);
  function load(file) {
    const src = fs.readFileSync(path.join(frontDir, file), 'utf8');
    vm.runInContext(src, ctx, { filename: file });
  }
  load('app.js');
  // Stub Grid and Mesh so devices.js boots without full SVG/table layout.
  const gridRenders = [];
  const meshRenders = [];
  win.MeshHarbor.Grid = {
    create: () => ({
      render(rows) { gridRenders.push(rows); },
      patchLive() {},
      setSort() {},
      setStorageKey() {},
      customized: () => false,
      openChooser() {},
      relayout() {},
    }),
  };
  win.MeshHarbor.Mesh = {
    create: () => ({
      render(view) { meshRenders.push(view); },
      rerender() {},
    }),
  };
  load('onboarding.js');
  load('overview.js');
  load('devices.js');
  load('gpu.js');

  function fireDomReady() {
    for (const fn of docEvents.DOMContentLoaded || []) fn();
  }

  return { win, doc, byId, navLinks, fireDomReady, gridRenders, meshRenders };
}

async function flush() {
  for (let i = 0; i < 6; i += 1) {
    await new Promise((r) => setImmediate(r));
  }
}

(async () => {
  const calls = [];
  let statusReply = {
    enrolled: true,
    personal_enrolled: false,
    has_invitations: true,
    agent_id: '611111111111111111111111',
    tenant_id: '622222222222222222222222',
    server_url: 'https://mesh.example',
    device_name: 'invited-laptop',
    agent_version: '0.5.4',
    service_running: true,
    service_kind: 'scmService',
    config_split: false,
  };
  let deviceViewReply = {
    available: true,
    status: {
      node_id: '611111111111111111111111',
      name: 'invited-laptop',
      version: '0.5.4',
      connected: true,
      personal_enrolled: false,
      orgs: [
        { label: 'primary', server_url: 'https://mesh.example', primary: true, enabled: true, connected: true, temporary: true },
      ],
    },
    peers: [
      { node_id: 'inv-peer', name: 'inviter-box', org: 'primary', online: true, overlay_ip: '100.64.0.9' },
    ],
  };
  let invitationsReply = {
    own_account: false,
    grants: [
      [
        '611111111111111111111111',
        {
          invite_id: '633333333333333333333333',
          inviter: 'Alex',
          org: 'Acme',
          access_until_ms: Date.now() + 3600_000,
          features: { desktop_view: true },
          features_revision: 1,
          revocation_pending: false,
        },
      ],
    ],
  };

  const h = createHarness(async (cmd, payload) => {
    calls.push({ cmd, payload });
    switch (cmd) {
      case 'cmd_launch_intent': return null;
      case 'cmd_status': return statusReply;
      case 'cmd_device_view': return deviceViewReply;
      case 'cmd_invitations': return invitationsReply;
      case 'cmd_default_device_name': return 'my-host';
      case 'cmd_leave':
        invitationsReply = { own_account: false, grants: [] };
        return null;
      case 'cmd_permissions': return { applicable: false };
      case 'cmd_system_grant_state': return { offered: false, signed_in: false };
      case 'cmd_update_status': return { stage: 'idle', current: '0.5.4' };
      case 'cmd_encoder_caps': return { available: false };
      case 'cmd_devices': return { items: [], total: 0, page: 1, per_page: 25, total_pages: 1 };
      case 'cmd_mesh': return { enabled: false, nodes: [], edges: [] };
      case 'cmd_gpu_fleet': return { summary: { hosts_online: 0, hosts_total: 0, gpus_free: 0, gpus_total: 0, gpus_busy: 0, gpus_held_idle: 0, gpus_fault: 0, gpus_warning: 0, fault_hosts: 0 }, hosts: [] };
      case 'cmd_gpu_users': return { rows: [] };
      default: return null;
    }
  }, '#/overview');

  h.fireDomReady();
  await flush();

  // 1. Invited-only nav & Overview assertions.
  assert.equal(h.navLinks.devices.hidden, true, 'Devices nav must be hidden when invited-only');
  assert.equal(h.navLinks.gpu.hidden, true, 'GPU Servers nav must be hidden when invited-only');
  assert.equal(h.byId.get('ov-enrolled-chip').textContent, 'Invited-only');
  assert.equal(h.byId.get('ov-invited-only').hidden, false, 'Overview invited-only CTA banner must be visible');
  assert.equal(h.byId.get('ov-btn-open-web').hidden, true, 'Open MeshHarbor button must be hidden when invited-only');
  assert.equal(h.byId.get('ov-counts').hidden, true, 'Overview peer counts must be hidden when invited-only');
  assert.equal(h.byId.get('ov-counts-label').hidden, true);

  // 2. Onboarding assertions while invited-only (manual token form removed).
  assert.equal(h.byId.get('login-card').hidden, false, '#login-card must stay visible when invited-only');
  assert.equal(h.byId.get('device-name').disabled, false, '#device-name must stay enabled when invited-only');
  assert.equal(h.byId.get('login-reenroll-note').hidden, true, 'Re-auth note must stay hidden when invited-only');
  assert.equal(h.byId.get('login-device-name-field').hidden, false);
  assert.equal(h.byId.get('btn-login').textContent, 'Sign in…');
  assert.equal(h.byId.get('join-card').hidden, false, 'Join card must stay usable with active invitations');
  assert.equal(h.byId.get('join-code').disabled, false);

  // Leave button reveals safe two-step inline confirmation before calling cmd_leave.
  const heldBtns = findButtons(h.byId.get('held-invitations'));
  const leaveBtn = heldBtns.find((b) => b.textContent === 'Leave invitation');
  assert.ok(leaveBtn, 'held invitation card must render a Leave invitation button');
  leaveBtn.click();
  await flush();
  assert.equal(
    calls.some((c) => c.cmd === 'cmd_leave'),
    false,
    'first click on Leave invitation must ask for confirmation instead of revoking immediately',
  );
  const confirmBtn = findButtons(h.byId.get('held-invitations')).find(
    (b) => b.textContent === 'Confirm leave',
  );
  assert.ok(confirmBtn, 'clicking Leave invitation must reveal Confirm leave button');
  confirmBtn.click();
  await flush();
  assert.ok(
    calls.some((c) => c.cmd === 'cmd_leave' && c.payload && c.payload.inviteId === '633333333333333333333333'),
    'Confirm leave button must invoke cmd_leave with the invitation id',
  );

  // 3. Direct navigation to #/devices and #/gpu while invited-only must redirect to overview
  //    AND never poll personal endpoints (while defense-in-depth keeps gate ready).
  calls.length = 0;
  h.win.MeshHarbor.navigate('devices');
  await flush();
  assert.equal(h.win.MeshHarbor.currentView(), 'overview', 'invited-only navigation to #/devices must redirect to overview');
  assert.equal(h.byId.get('devices-content').hidden, true);
  assert.equal(calls.filter((c) => c.cmd === 'cmd_devices' || c.cmd === 'cmd_mesh').length, 0, 'invited-only #/devices must not poll cmd_devices or cmd_mesh');

  h.win.MeshHarbor.navigate('gpu');
  await flush();
  assert.equal(h.win.MeshHarbor.currentView(), 'overview', 'invited-only navigation to #/gpu must redirect to overview');
  assert.equal(h.byId.get('gpu-content').hidden, true);
  assert.equal(h.byId.get('gpu-head-actions').hidden, true);
  assert.equal(calls.filter((c) => c.cmd === 'cmd_gpu_fleet' || c.cmd === 'cmd_gpu_users').length, 0, 'invited-only #/gpu must not poll cmd_gpu_fleet or cmd_gpu_users');

  // 4. Transition to personal enrollment + secondary temporary org.
  calls.length = 0;
  statusReply = {
    ...statusReply,
    personal_enrolled: true,
    has_invitations: true,
  };
  deviceViewReply = {
    available: true,
    status: {
      node_id: '699999999999999999999999',
      name: 'my-laptop',
      version: '0.5.4',
      connected: true,
      personal_enrolled: true,
      orgs: [
        { label: 'primary', server_url: 'https://mesh.example', primary: true, enabled: true, connected: true, temporary: false },
        { label: 'inviter-org', server_url: 'https://mesh.example', primary: false, enabled: true, connected: true, temporary: true },
      ],
    },
    peers: [
      { node_id: 'own-peer', name: 'my-desktop', org: 'primary', online: true, overlay_ip: '100.64.0.10' },
      { node_id: 'inv-peer', name: 'inviter-server', org: 'inviter-org', online: true, overlay_ip: '100.64.9.9' },
    ],
  };
  await h.win.MeshHarbor.refreshStatus();
  await h.win.MeshHarbor.refreshDeviceView();
  await flush();

  assert.equal(h.navLinks.devices.hidden, false, 'Devices nav must reappear once personally enrolled');
  assert.equal(h.navLinks.gpu.hidden, false, 'GPU Servers nav must reappear once personally enrolled');
  assert.equal(h.byId.get('login-card').hidden, true, '#login-card must hide once personally enrolled and healthy');
  assert.equal(h.byId.get('login-reenroll-note').hidden, true);
  assert.equal(h.byId.get('ov-enrolled-chip').textContent, 'Enrolled');

  // 4b. Auth-rejected personal device re-surfaces #login-card in browser reconnect mode.
  statusReply = {
    ...statusReply,
    attention: '/etc/meshharbor/re-enroll.required',
    attention_reason: 'auth_rejected',
  };
  await h.win.MeshHarbor.refreshStatus();
  await flush();
  assert.equal(h.byId.get('login-card').hidden, false, '#login-card must reappear when credentials were rejected');
  assert.equal(h.byId.get('login-reenroll-note').hidden, false, 'Re-auth note must appear in browser reconnect mode');
  assert.equal(h.byId.get('login-device-name-field').hidden, true, 'Device name field must hide in reconnect mode');
  assert.equal(h.byId.get('device-name').disabled, true);
  assert.equal(h.byId.get('btn-login').textContent, 'Sign in to reconnect…');
  // Restore healthy personal status for subsequent assertions.
  statusReply = {
    ...statusReply,
    attention: null,
    attention_reason: null,
  };
  await h.win.MeshHarbor.refreshStatus();
  await flush();
  assert.equal(h.byId.get('login-card').hidden, true);
  assert.equal(h.byId.get('ov-invited-only').hidden, true);
  assert.equal(h.byId.get('ov-btn-open-web').hidden, false);
  assert.equal(
    h.byId.get('ov-counts').textContent,
    '2 of 2 devices online',
    'Overview counts must include this device (matching Devices view) and exclude peers from temporary orgs',
  );

  // Navigate to #/gpu now that we are personally signed in: unlocks and polls once.
  h.win.MeshHarbor.navigate('gpu');
  await flush();
  assert.equal(h.byId.get('gpu-invited-gate').hidden, true);
  assert.equal(h.byId.get('gpu-content').hidden, false);
  assert.equal(calls.filter((c) => c.cmd === 'cmd_gpu_fleet').length, 1, 'entering #/gpu after personal sign-in must trigger exactly one fleet fetch');

  // Devices org dropdown hides temporary orgs when only 1 personal org remains.
  assert.equal(h.byId.get('dv-org').hidden, true, '#dv-org must stay hidden when only non-temporary org is primary');

  // With 2 personal orgs + 1 temporary org, #dv-org lists ONLY the 2 personal orgs.
  deviceViewReply = {
    ...deviceViewReply,
    status: {
      ...deviceViewReply.status,
      orgs: [
        { label: 'primary', server_url: 'https://mesh.example', primary: true, enabled: true, connected: true, temporary: false },
        { label: 'work', server_url: 'https://work.example', primary: false, enabled: true, connected: true, temporary: false },
        { label: 'inviter-org', server_url: 'https://mesh.example', primary: false, enabled: true, connected: true, temporary: true },
      ],
    },
  };
  await h.win.MeshHarbor.refreshDeviceView();
  await flush();
  const orgSel = h.byId.get('dv-org');
  assert.equal(orgSel.hidden, false, '#dv-org must show when 2+ non-temporary orgs exist');
  assert.deepEqual(
    orgSel.children.map((o) => o.value),
    ['primary', 'work'],
    '#dv-org must exclude orgs with temporary === true',
  );

  // 5. Static index.html hidden attributes & fail-closed before status resolves (devices.js + gpu.js).
  const indexHtml = fs.readFileSync(path.join(frontDir, 'index.html'), 'utf8');
  assert.ok(
    /<div\b[^>]*\bid="gpu-head-actions"[^>]*\bhidden\b/.test(indexHtml),
    'index.html must mark #gpu-head-actions hidden by default',
  );
  assert.ok(
    /<div\b[^>]*\bid="gpu-content"[^>]*\bhidden\b/.test(indexHtml),
    'index.html must mark #gpu-content hidden by default',
  );

  {
    const pendingCalls = [];
    let resolveStatus;
    const statusPromise = new Promise((r) => { resolveStatus = r; });
    const dvPending = {
      available: true,
      status: {
        node_id: '699999999999999999999999',
        name: 'my-laptop',
        version: '0.5.4',
        connected: true,
        orgs: [
          { label: 'primary', server_url: 'https://mesh.example', primary: true, enabled: true, connected: true, temporary: false },
        ],
      },
      peers: [
        { node_id: 'peer-1', name: 'peer-box', org: 'primary', online: true, overlay_ip: '100.64.0.10' },
      ],
    };
    const hBoot = createHarness(async (cmd, payload) => {
      pendingCalls.push({ cmd, payload });
      switch (cmd) {
        case 'cmd_launch_intent': return null;
        case 'cmd_status': return statusPromise;
        case 'cmd_device_view': return dvPending;
        case 'cmd_invitations': return { own_account: false, grants: [] };
        case 'cmd_default_device_name': return 'my-host';
        case 'cmd_permissions': return { applicable: false };
        case 'cmd_system_grant_state': return { offered: false, signed_in: false };
        case 'cmd_update_status': return { stage: 'idle', current: '0.5.4' };
        case 'cmd_encoder_caps': return { available: false };
        case 'cmd_devices': return { items: [], total: 0, page: 1, per_page: 25, total_pages: 1 };
        case 'cmd_mesh': return { enabled: true, nodes: [{ id: 'n1', name: 'my-laptop' }], edges: [] };
        case 'cmd_gpu_fleet': return { summary: { hosts_online: 0, hosts_total: 0, gpus_free: 0, gpus_total: 0, gpus_busy: 0, gpus_held_idle: 0, gpus_fault: 0, gpus_warning: 0, fault_hosts: 0 }, hosts: [] };
        case 'cmd_gpu_users': return { rows: [] };
        default: return null;
      }
    }, '#/devices');
    // Match index.html initial hidden attributes.
    hBoot.byId.get('devices-content').hidden = true;
    hBoot.byId.get('gpu-content').hidden = true;
    hBoot.byId.get('gpu-head-actions').hidden = true;
    hBoot.byId.get('gpu-invited-gate').hidden = true;
    hBoot.byId.get('devices-invited-gate').hidden = true;

    hBoot.fireDomReady();
    await flush();

    // Even though cmd_device_view already resolved with available: true, status is still null:
    // devices.js and gpu.js MUST fail closed!
    assert.equal(hBoot.byId.get('devices-content').hidden, true, '#devices-content must stay hidden while status === null');
    assert.equal(
      pendingCalls.filter((c) => c.cmd === 'cmd_devices' || c.cmd === 'cmd_mesh').length,
      0,
      'devices.js must not invoke cmd_devices or cmd_mesh while status === null',
    );
    assert.equal(hBoot.byId.get('gpu-content').hidden, true, '#gpu-content must stay hidden while status === null');
    assert.equal(hBoot.byId.get('gpu-head-actions').hidden, true, '#gpu-head-actions must stay hidden while status === null');
    assert.equal(hBoot.byId.get('gpu-invited-gate').hidden, true, '#gpu-invited-gate must stay hidden while status === null && !blocked');

    // Navigate to #/gpu while status is still null: still fails closed, no flash and no polls.
    hBoot.win.MeshHarbor.navigate('gpu');
    hBoot.doc.dispatchEvent(new hBoot.win.CustomEvent('meshharbor:view', { detail: 'gpu' }));
    await flush();
    assert.equal(hBoot.byId.get('gpu-content').hidden, true, '#gpu-content must stay hidden on #/gpu while status === null');
    assert.equal(hBoot.byId.get('gpu-head-actions').hidden, true, '#gpu-head-actions must stay hidden on #/gpu while status === null');
    assert.equal(
      pendingCalls.filter((c) => c.cmd === 'cmd_gpu_fleet' || c.cmd === 'cmd_gpu_users').length,
      0,
      'gpu.js must not poll while status === null',
    );

    // Return to #/devices and resolve status as personal: devices view wakes up and fetches once!
    hBoot.win.MeshHarbor.navigate('devices');
    hBoot.doc.dispatchEvent(new hBoot.win.CustomEvent('meshharbor:view', { detail: 'devices' }));
    await flush();
    resolveStatus({
      enrolled: true,
      personal_enrolled: true,
      has_invitations: false,
      agent_id: '699999999999999999999999',
      tenant_id: '622222222222222222222222',
      server_url: 'https://mesh.example',
      device_name: 'my-laptop',
      agent_version: '0.5.4',
      service_running: true,
      service_kind: 'scmService',
      config_split: false,
    });
    await flush();
    assert.equal(hBoot.byId.get('devices-content').hidden, false, '#devices-content must unhide once status resolves to personal');
    assert.equal(
      pendingCalls.filter((c) => c.cmd === 'cmd_devices').length,
      1,
      'transitioning from null to personal on #/devices must invoke cmd_devices once',
    );
    assert.equal(
      pendingCalls.filter((c) => c.cmd === 'cmd_mesh').length,
      1,
      'transitioning from null to personal on #/devices must invoke cmd_mesh once',
    );
  }

  // 6. Late-resolving in-flight cmd_mesh & cmd_devices after entering invited-only mode
  //    MUST NOT write mesh.view, render inviter data, or unhide #dv-mesh-body.
  {
    let resolveLateMesh;
    let resolveLateDevices;
    let curStatus = {
      enrolled: true,
      personal_enrolled: true,
      has_invitations: false,
      agent_id: '699999999999999999999999',
      tenant_id: '622222222222222222222222',
      server_url: 'https://mesh.example',
      device_name: 'my-laptop',
      agent_version: '0.5.4',
      service_running: true,
      service_kind: 'scmService',
      config_split: false,
    };
    let curDv = {
      available: true,
      status: {
        node_id: '699999999999999999999999',
        name: 'my-laptop',
        version: '0.5.4',
        connected: true,
        personal_enrolled: true,
        orgs: [
          { label: 'primary', server_url: 'https://mesh.example', primary: true, enabled: true, connected: true, temporary: false },
        ],
      },
      peers: [],
    };
    const hLate = createHarness(async (cmd) => {
      switch (cmd) {
        case 'cmd_launch_intent': return null;
        case 'cmd_status': return curStatus;
        case 'cmd_device_view': return curDv;
        case 'cmd_invitations': return { own_account: true, grants: [] };
        case 'cmd_default_device_name': return 'my-host';
        case 'cmd_permissions': return { applicable: false };
        case 'cmd_system_grant_state': return { offered: false, signed_in: false };
        case 'cmd_update_status': return { stage: 'idle', current: '0.5.4' };
        case 'cmd_encoder_caps': return { available: false };
        case 'cmd_devices': return new Promise((r) => { resolveLateDevices = r; });
        case 'cmd_mesh': return new Promise((r) => { resolveLateMesh = r; });
        default: return null;
      }
    }, '#/devices');
    hLate.byId.get('dv-mesh-body').hidden = true;
    hLate.fireDomReady();
    await flush();

    assert.ok(resolveLateMesh, 'cmd_mesh should be in-flight while personal on #/devices');
    assert.ok(resolveLateDevices, 'cmd_devices should be in-flight while personal on #/devices');
    const meshRendersBefore = hLate.meshRenders.length;
    const gridRendersBefore = hLate.gridRenders.length;

    // Switch to invited-only while cmd_mesh and cmd_devices are still in flight.
    curStatus = { ...curStatus, personal_enrolled: false, has_invitations: true };
    curDv = {
      ...curDv,
      status: {
        ...curDv.status,
        personal_enrolled: false,
        orgs: [{ label: 'primary', server_url: 'https://mesh.example', primary: true, enabled: true, connected: true, temporary: true }],
      },
    };
    await hLate.win.MeshHarbor.refreshStatus();
    await hLate.win.MeshHarbor.refreshDeviceView();
    await flush();
    assert.equal(hLate.byId.get('devices-invited-gate').hidden, false);
    assert.equal(hLate.byId.get('devices-content').hidden, true);
    assert.equal(hLate.byId.get('dv-mesh-body').hidden, true);
    assert.deepEqual(Array.from(hLate.gridRenders[hLate.gridRenders.length - 1] || []), [], 'entering invited-only must synchronously clear #dv-grid');
    const gridRendersAfterSwitch = hLate.gridRenders.length;

    // Now the stale in-flight requests resolve with inviter fleet/mesh data.
    resolveLateMesh({
      enabled: true,
      acl_mode: 'enforce',
      nodes: [{ id: 'inv-node', name: 'inviter-secret-host' }],
      edges: [],
    });
    resolveLateDevices({
      items: [{ id: 'inv-1', kind: 'agent', name: 'inviter-secret-host', presence: 'online' }],
      total: 1,
      page: 1,
      per_page: 25,
      total_pages: 1,
    });
    await flush();

    assert.equal(hLate.meshRenders.length, meshRendersBefore, 'late cmd_mesh after entering invited-only must NOT render inviter mesh');
    assert.equal(hLate.gridRenders.length, gridRendersAfterSwitch, 'late cmd_devices after entering invited-only must NOT render inviter devices');
    assert.equal(hLate.byId.get('dv-mesh-body').hidden, true, 'late cmd_mesh must NEVER unhide #dv-mesh-body');
    assert.equal(hLate.byId.get('devices-content').hidden, true);
  }

  // 7. Concurrent onboarding.js refreshInvitations() calls must NEVER duplicate cards
  //    (and stale out-of-order responses must not overwrite newer ones).
  {
    const invResolvers = [];
    const hInv = createHarness(async (cmd) => {
      switch (cmd) {
        case 'cmd_launch_intent': return null;
        case 'cmd_status': return {
          enrolled: true,
          personal_enrolled: false,
          has_invitations: true,
          agent_id: '611111111111111111111111',
          tenant_id: '622222222222222222222222',
          server_url: 'https://mesh.example',
          device_name: 'invited-laptop',
          agent_version: '0.5.4',
          service_running: true,
          service_kind: 'scmService',
          config_split: false,
        };
        case 'cmd_device_view': return { available: false, status: null, peers: [] };
        case 'cmd_invitations': return new Promise((r) => { invResolvers.push(r); });
        case 'cmd_default_device_name': return 'my-host';
        case 'cmd_permissions': return { applicable: false };
        case 'cmd_system_grant_state': return { offered: false, signed_in: false };
        case 'cmd_update_status': return { stage: 'idle', current: '0.5.4' };
        case 'cmd_encoder_caps': return { available: false };
        default: return null;
      }
    }, '#/onboarding');
    hInv.fireDomReady();
    // Trigger an overlapping refreshInvitations() via the refresh button AND view event.
    hInv.byId.get('refresh-invitations').click();
    await flush();
    assert.ok(invResolvers.length >= 2, 'overlapping refreshInvitations() calls should be in flight');

    const grantOld = {
      own_account: false,
      grants: [
        ['611111111111111111111111', {
          invite_id: '633333333333333333333331',
          inviter: 'StaleInviter',
          org: 'OldOrg',
          access_until_ms: Date.now() + 3600_000,
          features: { desktop_view: true },
          features_revision: 1,
          revocation_pending: false,
        }],
      ],
    };
    const grantFresh = {
      own_account: false,
      grants: [
        ['611111111111111111111111', {
          invite_id: '633333333333333333333332',
          inviter: 'FreshInviter',
          org: 'NewOrg',
          access_until_ms: Date.now() + 7200_000,
          features: { desktop_view: true },
          features_revision: 2,
          revocation_pending: false,
        }],
      ],
    };

    // Resolve newest call FIRST, then stale earlier calls AFTERWARDS.
    const lastIdx = invResolvers.length - 1;
    invResolvers[lastIdx](grantFresh);
    await flush();
    for (let i = 0; i < lastIdx; i += 1) {
      invResolvers[i](grantOld);
    }
    await flush();

    const heldContainer = hInv.byId.get('held-invitations');
    assert.equal(heldContainer.children.length, 1, 'concurrent refreshInvitations() must render each grant strictly ONCE (no duplicate cards)');
    assert.ok(
      collectText(heldContainer.children[0]).includes('FreshInviter'),
      'stale earlier cmd_invitations response must not overwrite the latest render',
    );
  }

  // 8. tunnels.js agentPeers() defense-in-depth drops temporary-org peers and empties when invited-only.
  {
    const tunnelsSrc = fs.readFileSync(path.join(frontDir, 'tunnels.js'), 'utf8');
    const mkTunnelsRealm = (invited, dv) => {
      const ctxObj = {
        window: {
          MeshHarbor: {
            $: () => null,
            invoke: async () => ({}),
            show() {},
            hide() {},
            fmtBytes: () => '0 B',
            on() {},
            get: (k) => (k === 'deviceView' ? dv : null),
            isInvitedOnly: () => invited,
            currentView: () => 'overview',
          },
        },
        document: {
          addEventListener() {},
          createElement: (tag) => new FakeElement(tag),
          dispatchEvent() {},
        },
        CustomEvent: class CustomEvent { constructor(type, init) { this.type = type; this.detail = init && init.detail; } },
        setTimeout: () => 1,
        clearTimeout() {},
        setInterval: () => 1,
        clearInterval() {},
        console,
        Map,
        Set,
        Date,
      };
      ctxObj.window.window = ctxObj.window;
      const patched = tunnelsSrc.replace(
        '  function agentPeers() {',
        '  window.__testAgentPeers = agentPeers;\n  function agentPeers() {',
      );
      vm.runInNewContext(patched, ctxObj, { filename: 'tunnels.js' });
      return ctxObj.window.__testAgentPeers;
    };

    const dvMixed = {
      available: true,
      status: {
        personal_enrolled: true,
        orgs: [
          { label: 'primary', primary: true, temporary: false },
          { label: 'inviter-org', primary: false, temporary: true },
        ],
      },
      peers: [
        { agent_id: 'a-own', name: 'my-box', org: 'primary', online: true },
        { agent_id: 'a-temp', name: 'inviter-box', org: 'inviter-org', online: true },
      ],
    };
    const personalAgentPeers = mkTunnelsRealm(false, dvMixed)();
    assert.deepEqual(
      personalAgentPeers.map((p) => p.agent_id),
      ['a-own'],
      'tunnels.js agentPeers() must exclude peers from temporary orgs',
    );
    const invitedAgentPeers = mkTunnelsRealm(true, dvMixed)();
    assert.deepEqual(
      Array.from(invitedAgentPeers),
      [],
      'tunnels.js agentPeers() must return empty when invited-only',
    );
  }

  // 9. Unenrolled desktop MUST show neutral "Not signed in" instead of "Server unreachable" / "Service offline".
  {
    const hUnenrolled = createHarness(async (cmd) => {
      switch (cmd) {
        case 'cmd_launch_intent': return null;
        case 'cmd_status': return {
          enrolled: false,
          personal_enrolled: false,
          has_invitations: false,
          service_running: false,
          service_kind: 'notInstalled',
          config_split: false,
        };
        case 'cmd_device_view': return { available: false, status: null, peers: [] };
        case 'cmd_invitations': return { own_account: false, grants: [] };
        case 'cmd_default_device_name': return 'fresh-mac';
        case 'cmd_permissions': return { applicable: false };
        case 'cmd_system_grant_state': return { offered: false, signed_in: false };
        case 'cmd_update_status': return { stage: 'idle', current: '0.5.7' };
        case 'cmd_encoder_caps': return { available: false };
        default: return null;
      }
    }, '#/overview');
    hUnenrolled.fireDomReady();
    await flush();
    assert.equal(hUnenrolled.byId.get('conn-label').textContent, 'Not signed in');
    assert.equal(hUnenrolled.byId.get('ov-link').textContent, 'Not signed in');
    assert.equal(hUnenrolled.byId.get('ov-enrolled-chip').textContent, 'Not signed in');
    assert.equal(hUnenrolled.byId.get('ov-invites-card').hidden, true);
  }

  // 10. Primary offline + secondary invite online shows truthful partial status and 1-click stale-primary recovery.
  {
    const retireCalls = [];
    const hPartial = createHarness(async (cmd) => {
      retireCalls.push(cmd);
      switch (cmd) {
        case 'cmd_launch_intent': return null;
        case 'cmd_status': return {
          enrolled: true,
          personal_enrolled: true,
          has_invitations: true,
          agent_id: '611111111111111111111111',
          tenant_id: '622222222222222222222222',
          server_url: 'https://mesh.example',
          device_name: 'macbook',
          service_running: true,
          service_kind: 'userAutostart',
          config_split: false,
          attention: '/tmp/needs-attention.txt',
          attention_reason: 'auth_rejected',
          attention_message: 're-enrollment required',
        };
        case 'cmd_device_view': return {
          available: true,
          status: {
            node_id: '611111111111111111111111',
            name: 'macbook',
            connected: false,
            personal_enrolled: true,
            orgs: [
              { label: 'primary', server_url: 'https://mesh.example', primary: true, enabled: true, connected: false, temporary: false },
              { label: 'org-2', server_url: 'https://mesh.example', primary: false, enabled: true, connected: true, temporary: true },
            ],
          },
          peers: [],
        };
        case 'cmd_invitations': return {
          own_account: true,
          grants: [[
            '644444444444444444444444',
            {
              invite_id: '655555555555555555555555',
              inviter: 'Admin',
              org: 'Lab',
              access_until_ms: Date.now() + 7200_000,
              features: { ssh: true },
              features_revision: 1,
              revocation_pending: false,
            },
          ]],
        };
        case 'cmd_retire_stale_primary': return {
          enrolled: true,
          personal_enrolled: false,
          has_invitations: true,
          service_running: true,
        };
        case 'cmd_default_device_name': return 'macbook';
        case 'cmd_permissions': return { applicable: false };
        case 'cmd_system_grant_state': return { offered: false, signed_in: false };
        case 'cmd_update_status': return { stage: 'idle', current: '0.5.7' };
        case 'cmd_encoder_caps': return { available: false };
        default: return null;
      }
    }, '#/overview');
    hPartial.fireDomReady();
    await flush();
    assert.equal(hPartial.byId.get('conn-label').textContent, 'Invite active · account offline');
    assert.equal(hPartial.byId.get('ov-link').textContent, 'primary offline · invite connected');
    assert.equal(hPartial.byId.get('ov-invites-card').hidden, false);
    assert.equal(hPartial.byId.get('ov-attention-retire').hidden, false);
    hPartial.byId.get('ov-attention-retire').click();
    await flush();
    assert.ok(retireCalls.includes('cmd_retire_stale_primary'), 'retire button must invoke cmd_retire_stale_primary');
  }

  // 11. Smart invite code extraction (leading zeros preserved + ambiguous code rejected) +
  //     staged progress with service-start recovery (without needing a new code).
  {
    const joinCalls = [];
    let currentDv = { available: false, status: null, peers: [] };
    const hJoin = createHarness(async (cmd, payload) => {
      joinCalls.push({ cmd, payload });
      switch (cmd) {
        case 'cmd_launch_intent': return null;
        case 'cmd_status': return {
          enrolled: false,
          personal_enrolled: false,
          has_invitations: false,
          service_running: false,
          service_kind: 'notInstalled',
          config_split: false,
        };
        case 'cmd_device_view': return currentDv;
        case 'cmd_invitations': return { own_account: false, grants: [] };
        case 'cmd_default_device_name': return 'friend-mac';
        case 'cmd_permissions': return { applicable: false };
        case 'cmd_system_grant_state': return { offered: false, signed_in: false };
        case 'cmd_update_status': return { stage: 'idle', current: '0.5.7' };
        case 'cmd_encoder_caps': return { available: false };
        case 'cmd_join_preview': return {
          inviter: 'Alice',
          org: 'Research Lab',
          access_until_ms: Date.now() + 7200_000,
          remaining_secs: 7200,
          features_supported: true,
          server: 'https://mesh.example',
          gpu_server: true,
          allow_role_count: 2,
          server_now_ms: Date.now(),
        };
        case 'cmd_join': return {
          enrolled: true,
          personal_enrolled: false,
          has_invitations: true,
          service_running: false,
          saved: true,
          service_started: false,
          service_error: 'launchctl bootstrap failed',
          restart_triggered: false,
          attached: false,
          invite_id: '666666666666666666666666',
          inviter: 'Alice',
          org: 'Research Lab',
          access_until_ms: Date.now() + 7200_000,
        };
        case 'cmd_service_start':
          currentDv = {
            available: true,
            status: {
              node_id: '677777777777777777777777',
              name: 'friend-mac',
              connected: true,
              overlay_ip: '100.64.0.88',
              personal_enrolled: false,
              orgs: [{ label: 'primary', server_url: 'https://mesh.example', primary: true, enabled: true, connected: true, temporary: true }],
            },
            peers: [],
          };
          return null;
        default: return null;
      }
    }, '#/onboarding');
    hJoin.fireDomReady();
    await flush();

    // Ambiguous pasted text with two 8-digit numbers must fail before calling backend.
    const codeInput = hJoin.byId.get('join-code');
    codeInput.value = 'Code 1234-5678 or backup 8765-4321';
    hJoin.byId.get('btn-join').click();
    await flush();
    assert.equal(joinCalls.filter((c) => c.cmd === 'cmd_join_preview').length, 0);
    assert.ok(hJoin.byId.get('join-feedback').textContent.includes('Multiple 8-digit'));

    // Pasting full message with leading zeros extracts exact '0012-3456'.
    codeInput.value = 'Join MeshHarbor with code 0012 3456 (expires in 2h)';
    hJoin.byId.get('btn-join').click();
    await flush();
    const previewCall = joinCalls.find((c) => c.cmd === 'cmd_join_preview');
    assert.ok(previewCall && previewCall.payload.code === '0012-3456', 'leading zeros must be preserved on paste');
    assert.equal(hJoin.byId.get('join-pending').hidden, false);

    // Click 'Remote support' preset and accept.
    const supportBtn = findButtons(hJoin.byId.get('join-pending')).find((b) => b.textContent === 'Remote support');
    assert.ok(supportBtn, 'Remote support preset button must render');
    supportBtn.click();
    const acceptBtn = findButtons(hJoin.byId.get('join-pending')).find((b) => b.textContent === 'Accept & connect');
    assert.ok(acceptBtn, 'Accept & connect button must render');
    acceptBtn.click();
    await flush();

    const joinCall = joinCalls.find((c) => c.cmd === 'cmd_join');
    assert.ok(joinCall, 'cmd_join must be called');
    assert.equal(joinCall.payload.code, '0012-3456');
    assert.equal(joinCall.payload.server, 'https://mesh.example');
    assert.equal(joinCall.payload.features, 'desktop_view,desktop_control,clipboard,files');

    // Progress card surfaces service startup failure without asking for a new code.
    const prog = hJoin.byId.get('join-progress');
    assert.equal(prog.hidden, false);
    const fixBtn = findButtons(prog).find((b) => b.textContent === 'Install & start service');
    assert.ok(fixBtn, 'service error must render 1-click Install & start service recovery button');
    fixBtn.click();
    await flush();
    assert.ok(joinCalls.some((c) => c.cmd === 'cmd_service_start'), 'recovery button must invoke cmd_service_start');
  }

  console.log('invite-isolation.cjs: all invited-only, status, join progress and isolation checks passed');
})();
