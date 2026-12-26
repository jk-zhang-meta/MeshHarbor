// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//
// Comprehensive headless verification of the 4-state desktop auth lifecycle
// (States A/B/C/D and all 6 transitions: C->A, D->B, A->C, B->D, C->C', D->D'),
// synchronous identity reset across all views, late-response epoch rejection,
// per-grant invitation pill accuracy, and live EN <-> zh-CN switching.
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
    this.readOnly = false;
    this.open = false;
    this.value = '';
    this.title = '';
    this._textContent = '';
    this.style = {};
    this.dataset = {};
    this.attrs = {};
    this.children = [];
    this.events = {};
    this.classList = new FakeClassList(this);
    this._className = '';
    this.parentNode = null;
  }
  get textContent() {
    return this._textContent;
  }
  set textContent(v) {
    this._textContent = String(v == null ? '' : v);
    if (this._textContent === '') {
      this.children = [];
    }
  }
  get childNodes() {
    return this.children;
  }
  get firstChild() {
    return this.children[0] || null;
  }
  get nextSibling() {
    if (!this.parentNode) return null;
    const idx = this.parentNode.children.indexOf(this);
    return idx >= 0 ? this.parentNode.children[idx + 1] || null : null;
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
    for (const n of nodes) {
      if (n && typeof n === 'object') n.parentNode = this;
      this.children.push(n);
    }
  }
  appendChild(node) {
    if (node && typeof node === 'object') node.parentNode = this;
    this.children.push(node);
    return node;
  }
  insertBefore(node, ref) {
    if (node && node.parentNode === this) {
      const oldIdx = this.children.indexOf(node);
      if (oldIdx >= 0) this.children.splice(oldIdx, 1);
    }
    if (node && typeof node === 'object') node.parentNode = this;
    if (!ref) {
      this.children.push(node);
    } else {
      const idx = this.children.indexOf(ref);
      if (idx >= 0) this.children.splice(idx, 0, node);
      else this.children.push(node);
    }
    return node;
  }
  remove() {
    if (!this.parentNode) return;
    const idx = this.parentNode.children.indexOf(this);
    if (idx >= 0) this.parentNode.children.splice(idx, 1);
    this.parentNode = null;
  }
  replaceChildren(...nodes) {
    for (const ch of this.children) {
      if (ch && typeof ch === 'object') ch.parentNode = null;
    }
    this.children = [];
    this.append(...nodes);
  }
  reset() {
    this.value = '';
  }
  focus() {}
  addEventListener(name, fn) {
    (this.events[name] = this.events[name] || []).push(fn);
  }
  click() {
    for (const fn of this.events.click || []) {
      fn({ target: this, preventDefault() {}, stopPropagation() {} });
    }
  }
  matches() {
    return false;
  }
  querySelector(sel) {
    if (sel === 'p') {
      return this.children.find((c) => c instanceof FakeElement && c.tagName === 'P') || null;
    }
    return null;
  }
  querySelectorAll() {
    return [];
  }
  closest() {
    return null;
  }
}

function collectText(node) {
  if (!node) return '';
  if (typeof node === 'string') return node;
  let out = String(node.textContent || node.text || '');
  for (const ch of node.children || []) {
    out += ' ' + collectText(ch);
  }
  return out;
}

function createHarness(invokeHandler, initialHash) {
  const byId = new Map();
  const docEvents = {};
  const winEvents = {};
  const tauriEvents = {};
  const eventTimeline = [];
  const navLinks = {};
  const protectedByDefault = new Set(['devices', 'gpu', 'account']);

  for (const v of ['overview', 'devices', 'gpu', 'account', 'recordings', 'settings', 'onboarding']) {
    const a = new FakeElement('a');
    a.dataset.view = v;
    if (protectedByDefault.has(v)) a.hidden = true;
    navLinks[v] = a;
  }

  function ensureId(id, tag = 'div') {
    if (!byId.has(id)) byId.set(id, new FakeElement(tag, id));
    return byId.get(id);
  }

  for (const id of [
    'brand-version', 'conn-dot', 'conn-label',
    'sidebar-account', 'sb-signin-btn', 'sb-invited-badge', 'sb-account-wrap', 'sb-account-btn',
    'sb-account-avatar', 'sb-account-label', 'sb-account-menu', 'sb-account-menu-email',
    'sb-switch-btn', 'sb-signout-btn', 'sb-account-progress', 'sb-account-progress-text',
    'sb-approval-manual', 'sb-approval-code', 'sb-approval-url', 'sb-approval-copy-url',
    'sb-approval-copy-code', 'sb-approval-copy-feedback',
    'sb-switch-cancel', 'sb-account-notice', 'sb-account-error',
    'sb-signout-modal', 'sb-signout-title', 'sb-signout-account', 'sb-signout-body', 'sb-signout-error',
    'sb-signout-confirm', 'sb-signout-manage-invites', 'sb-signout-cancel',
    'login-card', 'login-reenroll-note', 'login-device-name-field', 'device-name',
    'btn-login', 'login-pending', 'enroll-result',
    'ob-switch-card', 'ob-switch-chip', 'ob-switch-account-info', 'btn-switch-account',
    'btn-ob-signout', 'ob-switch-pending',
    'join-card', 'join-code', 'join-device-name', 'join-feedback',
    'btn-join', 'join-pending', 'join-progress',
    'held-card', 'held-invitations-warn', 'held-invitations', 'refresh-invitations',
    'ov-not-enrolled', 'ov-invited-only', 'ov-btn-signin-own', 'ov-attention',
    'ov-attention-msg', 'ov-attention-path', 'ov-attention-reenroll', 'ov-attention-retire',
    'ov-attention-action-msg',
    'ov-invites-card', 'ov-invites-list', 'ov-invites-chip', 'ov-btn-manage-invites',
    'ov-enrolled-chip', 'ov-server', 'ov-app-version', 'ov-service', 'ov-name',
    'ov-link', 'ov-daemon-version', 'ov-ip', 'ov-counts-label', 'ov-counts',
    'ov-dns-label', 'ov-dns', 'ov-open-web-actions', 'ov-btn-open-web',
    'ov-exit-card', 'ov-exit-selector', 'ov-exit-chip', 'ov-exit-status',
    'ov-grant-system', 'ov-btn-grant-system', 'ov-grant-system-msg', 'ov-btn-onboard',
    'ov-files-open', 'ov-files-change', 'ov-files-default',
    'btn-check-update', 'btn-apply-update', 'ov-update-banner-btn', 'action-output',
    'devices-unavailable', 'devices-invited-gate', 'dv-btn-signin-own', 'devices-content',
    'dv-org', 'dv-grid', 'dv-search', 'dv-page-size', 'dv-prev', 'dv-next',
    'dv-refresh', 'dv-cols-btn', 'dv-cols-dialog', 'dv-total', 'dv-pager-range',
    'dv-grid-status', 'dv-grid-error', 'dv-mesh-wrap', 'dv-mesh', 'dv-mesh-tip',
    'dv-mesh-legend', 'dv-mesh-controls', 'dv-mesh-note', 'dv-mesh-body', 'dv-mesh-meta',
    'gpu-head-actions', 'gpu-invited-gate', 'gpu-btn-signin-own', 'gpu-content',
    'gpu-live-toggle', 'gpu-live-wrap', 'gpu-btn-refresh', 'gpu-btn-open-web',
    'gpu-panel-fleet', 'gpu-panel-users', 'gpu-error', 'gpu-error-msg', 'gpu-updated',
    'gpu-hosts', 'gpu-empty', 'gpu-empty-title', 'gpu-empty-body', 'gpu-empty-reset',
    'gpu-changes', 'gpu-changes-list', 'gpu-changes-clear', 'gpu-copy-toast', 'gpu-copy-toast-msg',
    'gpu-users-empty', 'gpu-users-table', 'gpu-users-tbody',
    'gpu-summary', 'gpu-kpi-hosts', 'gpu-kpi-free', 'gpu-kpi-busy', 'gpu-kpi-held',
    'gpu-kpi-fault', 'gpu-kpi-fault-card', 'gpu-kpi-fault-sub',
    'st-rename-card', 'st-cfg-card', 'st-split-banner', 'cfg-restart-bar', 'cfg-restart-text',
    'cfg-restart-actions', 'cfg-search-wrap', 'cfg-search', 'cfg-search-count', 'cfg-rows',
    'rename-form', 'rename-input', 'rename-sync-state', 'st-service', 'st-log-dir',
    'st-config-dir', 'btn-goto-onboarding', 'btn-config-cleanup', 'btn-service-install',
    'btn-service-uninstall', 'btn-open-logs', 'btn-open-config', 'btn-log-refresh',
    'log-source', 'log-filter', 'log-follow', 'log-path', 'log-view', 'settings-result',
    'account-received', 'account-sent', 'account-error', 'account-notice',
    'acc-refresh-btn', 'acc-received-count', 'acc-received-empty', 'acc-received-list',
    'acc-sent-count', 'acc-sent-empty', 'acc-sent-list', 'acc-share-form',
    'acc-share-device', 'acc-share-recipient', 'acc-share-view', 'acc-share-control',
    'acc-share-files', 'acc-share-duration', 'acc-share-submit', 'acc-share-form-msg',
    'acc-inv-count', 'acc-inv-empty', 'acc-inv-list', 'acc-join-form',
    'acc-join-code', 'acc-join-preview-btn', 'acc-join-preview-box', 'acc-join-msg',
    'wl-dev-enrolled', 'wl-dev-unenrolled', 'wl-dev-unenrolled-title', 'wl-dev-unenrolled-body',
    'wl-dev-name', 'wl-dev-server', 'wl-dev-offline',
    'wl-btn-next', 'wl-btn-back', 'wl-btn-skip', 'wl-btn-enroll', 'wl-btn-invite', 'wl-btn-net-enable',
    'wl-btn-apply', 'wl-login-toggle', 'wl-btn-files-open',
    'wl-btn-files-change', 'wl-btn-files-default', 'wl-net-user', 'wl-net-state',
    'wl-net-user-title', 'wl-net-user-text', 'wl-pending', 'wl-pending-text',
  ]) {
    ensureId(id);
  }
  ensureId('sb-signout-modal').hidden = true;
  ensureId('sb-signout-account').hidden = true;
  ensureId('sb-account-menu').hidden = true;
  ensureId('sb-account-wrap').hidden = true;
  ensureId('sb-invited-badge').hidden = true;
  ensureId('sb-account-progress').hidden = true;
  ensureId('sb-approval-manual').hidden = true;
  ensureId('sb-approval-copy-feedback').hidden = true;
  ensureId('sb-account-notice').hidden = true;
  ensureId('sb-account-error').hidden = true;
  ensureId('devices-invited-gate').appendChild(new FakeElement('p'));

  for (const v of ['overview', 'devices', 'gpu', 'account', 'recordings', 'settings', 'onboarding', 'welcome']) {
    const sec = ensureId('view-' + v, 'section');
    sec.hidden = true;
  }

  const location = { hash: initialHash || '#/overview' };
  const doc = {
    readyState: 'complete',
    hidden: false,
    visibilityState: 'visible',
    activeElement: null,
    documentElement: { clientWidth: 1280, clientHeight: 800, lang: 'en', setAttribute() {} },
    getElementById: (id) => byId.get(id) || null,
    createElement: (tag) => new FakeElement(tag),
    createTextNode: (text) => ({ text, data: text }),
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

  const storage = new Map();
  const clipboardWrites = [];
  const win = {
    document: doc,
    location,
    history: { replaceState(_s, _t, url) { location.hash = url; } },
    innerWidth: 1280,
    innerHeight: 800,
    localStorage: {
      getItem: (k) => (storage.has(k) ? storage.get(k) : null),
      setItem: (k, v) => { storage.set(k, String(v)); },
    },
    __TAURI__: {
      core: {
        invoke: async (cmd, payload) => {
          eventTimeline.push('invoke:' + cmd);
          return invokeHandler(cmd, payload);
        },
      },
      event: {
        listen: async (name, cb) => {
          eventTimeline.push('listen:' + name);
          (tauriEvents[name] = tauriEvents[name] || []).push(cb);
          return () => {};
        },
      },
    },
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
    setTimeout: () => 1,
    clearTimeout: () => {},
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
    navigator: {
      language: 'en-US',
      languages: ['en-US'],
      clipboard: {
        writeText: async (text) => { clipboardWrites.push(text); },
      },
    },
  };
  win.window = win;
  win.globalThis = win;

  const ctx = vm.createContext(win);
  function load(file) {
    const src = fs.readFileSync(path.join(frontDir, file), 'utf8');
    vm.runInContext(src, ctx, { filename: file });
  }
  load('i18n.js');
  load('app.js');

  const gridRenders = [];
  const meshRenders = [];
  const routesEvents = [];
  doc.addEventListener('meshharbor:routes', (ev) => routesEvents.push(ev.detail));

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

  load('overview.js');
  load('devices.js');
  load('gpu.js');
  load('onboarding.js');
  load('settings.js');
  load('account.js');
  load('welcome.js');

  function fireDomReady() {
    for (const fn of docEvents.DOMContentLoaded || []) fn();
  }

  function emitTauriEvent(name, payload) {
    for (const cb of tauriEvents[name] || []) cb({ payload });
  }

  return { win, doc, byId, navLinks, fireDomReady, emitTauriEvent, gridRenders, meshRenders, routesEvents, eventTimeline, clipboardWrites };
}

async function flush() {
  for (let i = 0; i < 8; i += 1) {
    await new Promise((r) => setImmediate(r));
  }
}

function makeStatus(overrides) {
  return {
    enrolled: true,
    personal_enrolled: true,
    has_invitations: false,
    agent_id: 'aaaa11111111111111111111',
    tenant_id: 'tttt11111111111111111111',
    server_url: 'https://mesh.example',
    device_name: 'alice-laptop',
    agent_version: '0.6.0',
    service_running: true,
    service_kind: 'scmService',
    config_split: false,
    log_dir: '/var/log/meshharbor',
    config_dir: '/etc/meshharbor',
    ...overrides,
  };
}

function makeSnapshot(overrides) {
  const signedIn = overrides.signed_in !== undefined ? overrides.signed_in : true;
  const status = overrides.status || makeStatus({
    enrolled: signedIn || Boolean(overrides.has_invitations),
    personal_enrolled: signedIn,
    has_invitations: Boolean(overrides.has_invitations),
  });
  return {
    revision: 1,
    auth_epoch: 1,
    phase: 'ready',
    operation: null,
    signed_in: signedIn,
    account: signedIn
      ? {
          email: 'alice@example.com',
          server_url: status.server_url,
          tenant_id: status.tenant_id,
          agent_id: status.agent_id,
        }
      : null,
    status,
    identity_key: signedIn
      ? `${status.server_url}|${status.tenant_id}|${status.agent_id}`
      : null,
    ...overrides,
  };
}

(async () => {
  // 0. Static checks: protected nav links hidden by default in index.html & zero token copy in onboarding/overview/settings/welcome.
  const indexHtml = fs.readFileSync(path.join(frontDir, 'index.html'), 'utf8');
  for (const v of ['devices', 'gpu', 'account']) {
    assert.ok(
      new RegExp(`<a\\b[^>]*data-view="${v}"[^>]*\\bhidden\\b`).test(indexHtml),
      `index.html must mark nav link data-view="${v}" hidden by default`,
    );
  }
  assert.ok(!indexHtml.includes('data-view="tunnels"'), 'index.html must not contain removed Routes nav link');
  assert.ok(!/Enroll it with a\s+token/i.test(indexHtml), 'index.html must not contain stale enrollment token copy');
  assert.ok(!/Need a new token/i.test(indexHtml), 'index.html must not contain stale token refresh copy');

  // 1. State C -> A (Logout from #/devices) + monotonic revision guard + listen-before-fetch + standby daemon neutrality.
  {
    const calls = [];
    let accountSnap = makeSnapshot({ revision: 10, auth_epoch: 1 });
    let dvReply = {
      available: true,
      status: {
        node_id: 'aaaa11111111111111111111',
        name: 'alice-laptop',
        version: '0.6.0',
        connected: true,
        overlay_ip: '100.64.0.5',
        personal_enrolled: true,
        exit_node: { selector: 'exit-1', active: true, v6_active: true, dns_steered: true },
        dns: { magic_domain: 'alice.mesh', resolver_bound: true, os_steer_active: true, answer_aaaa: true },
        orgs: [{ label: 'primary', agent_id: 'aaaa11111111111111111111', primary: true, enabled: true, connected: true, temporary: false }],
      },
      peers: [{ node_id: 'p1', agent_id: 'bbbb11111111111111111111', name: 'alice-gpu-box', org: 'primary', online: true, overlay_ip: '100.64.0.6' }],
    };
    const h = createHarness(async (cmd, payload) => {
      calls.push({ cmd, payload });
      switch (cmd) {
        case 'cmd_launch_intent': return null;
        case 'cmd_account_state': return accountSnap;
        case 'cmd_status': return accountSnap.status;
        case 'cmd_device_view': return dvReply;
        case 'cmd_invitations': return { own_account: accountSnap.signed_in, grants: [] };
        case 'cmd_devices':
          return {
            items: [{ id: 'bbbb11111111111111111111', kind: 'agent', name: 'alice-gpu-box', presence: 'online', overlay_ip: '100.64.0.6' }],
            total: 1, page: 1, per_page: 25, total_pages: 1,
          };
        case 'cmd_mesh': return { enabled: true, nodes: [{ id: 'n1', name: 'alice-gpu-box' }], edges: [] };
        case 'cmd_gpu_fleet':
          return {
            summary: { hosts_online: 1, hosts_total: 1, gpus_free: 2, gpus_total: 2, gpus_busy: 0, gpus_held_idle: 0, gpus_fault: 0, gpus_warning: 0, fault_hosts: 0 },
            hosts: [{
              agent_id: 'bbbb11111111111111111111', name: 'alice-gpu-box', is_online: true, freshness: 'fresh', status: 'ok',
              free_count: 2, total_count: 2,
              gpus: [{ idx: 0, uuid: 'GPU-ALICE-0', name: 'RTX 4090', state: 'free', util_pct: 2, mem_used_mb: 100, mem_total_mb: 24576 }],
            }],
          };
        case 'cmd_config_entries':
          return [{ key: 'overlay_enabled', value: 'true', default: 'true', kind: 'bool', description: 'Overlay' }];
        case 'cmd_tunnels_view':
          return {
            available: true,
            routes: [{ route: { id: 'r1', kind: 'forward', local: 5432, remote: '10.0.0.5:5432', node: 'bbbb11111111111111111111', enabled: true }, state: { state: 'active' } }],
            flows: [],
          };
        case 'cmd_open_account':
          throw new Error('server unreachable (503) SECRET_DIAGNOSTIC');
        case 'cmd_sign_out': {
          const standbyStatus = makeStatus({
            enrolled: false, personal_enrolled: false, has_invitations: false,
            agent_id: '', tenant_id: '', server_url: '', device_name: '',
          });
          dvReply = {
            available: true,
            status: { node_id: '', name: '', version: '0.6.0', connected: false, personal_enrolled: false, orgs: [] },
            peers: [],
          };
          accountSnap = makeSnapshot({
            revision: 11, auth_epoch: 2, signed_in: false, status: standbyStatus,
          });
          return accountSnap;
        }
        default: return null;
      }
    }, '#/devices');

    h.fireDomReady();
    await flush();

    // Verify listen('meshharbor:auth-changed') occurred BEFORE cmd_account_state!
    const listenIdx = h.eventTimeline.indexOf('listen:meshharbor:auth-changed');
    const fetchIdx = h.eventTimeline.indexOf('invoke:cmd_account_state');
    assert.ok(listenIdx >= 0 && fetchIdx > listenIdx, 'must subscribe to meshharbor:auth-changed BEFORE initial cmd_account_state');

    // State C populated across Devices, GPU, Settings, Account, Overview, Sidebar!
    assert.equal(h.navLinks.devices.hidden, false);
    assert.equal(h.navLinks.gpu.hidden, false);
    assert.equal(h.navLinks.account.hidden, false);
    assert.equal(h.byId.get('sb-account-label').textContent, 'alice@example.com');
    assert.equal(h.byId.get('conn-label').textContent, 'Connected');
    assert.equal(h.byId.get('ov-btn-open-web').hidden, false);
    assert.equal(h.byId.get('ov-exit-card').hidden, false);
    assert.equal(h.byId.get('ov-dns').hidden, false);

    // Visit GPU, Settings, Account to populate their caches & DOM, then return to Devices.
    h.win.MeshHarbor.navigate('gpu');
    await flush();
    assert.ok(collectText(h.byId.get('gpu-hosts')).includes('alice-gpu-box'));

    h.win.MeshHarbor.navigate('settings');
    await flush();
    assert.ok(h.byId.get('cfg-rows').children.length > 0, 'Settings config rows populated in State C');
    h.win.MeshHarbor.settingsPendingRestart.add('overlay_enabled');
    assert.equal(h.byId.get('cfg-restart-bar').hidden, false);

    // Navigating to removed #/tunnels gracefully falls back to overview.
    h.win.MeshHarbor.navigate('tunnels');
    await flush();
    assert.equal(h.win.MeshHarbor.currentView(), 'overview');

    h.win.MeshHarbor.navigate('account');
    await flush();
    h.byId.get('account-sent').click();
    await flush();
    assert.equal(h.byId.get('account-error').hidden, false);
    assert.equal(h.byId.get('account-error').textContent, 'Couldn’t reach the server. Try again.',
      'account errors must give actionable guidance without exposing native diagnostics');

    // Return to Devices (protected view) and seed enroll-result as well.
    h.byId.get('enroll-result').hidden = false;
    h.byId.get('enroll-result').textContent = 'Enrolled.';
    h.win.MeshHarbor.navigate('devices');
    await flush();
    assert.equal(h.win.MeshHarbor.currentView(), 'devices');

    // Open sidebar account menu -> click Sign out -> verify State C confirmation copy -> Confirm!
    h.byId.get('sb-account-btn').click();
    assert.equal(h.byId.get('sb-account-menu').hidden, false);
    h.byId.get('sb-signout-btn').click();
    await flush();
    assert.equal(h.byId.get('sb-signout-modal').hidden, false);
    assert.ok(h.byId.get('sb-signout-body').textContent.includes('disconnects'));
    assert.equal(h.byId.get('sb-signout-manage-invites').hidden, true);

    h.byId.get('sb-signout-confirm').click();
    await flush();

    // Verify immediate C -> A results!
    assert.equal(h.byId.get('sb-signout-modal').hidden, true);
    assert.equal(h.win.MeshHarbor.currentView(), 'overview', 'Logout from #/devices must immediately redirect to overview');
    for (const v of ['devices', 'gpu', 'account']) {
      assert.equal(h.navLinks[v].hidden, true, `nav link ${v} must hide on logout`);
    }
    assert.equal(h.byId.get('conn-label').textContent, 'Not signed in', 'State A standby daemon must show Not signed in');
    assert.equal(h.byId.get('conn-dot').className, 'dot dot-off');
    assert.equal(h.byId.get('sb-signin-btn').hidden, false);
    assert.equal(h.byId.get('sb-account-wrap').hidden, true);

    // Every single view's caches & DOM wiped synchronously!
    assert.deepEqual(Array.from(h.gridRenders[h.gridRenders.length - 1] || []), [], 'Devices grid must be cleared via render([])');
    assert.equal(h.byId.get('gpu-hosts').textContent, '', 'GPU hosts DOM must be cleared');
    assert.equal(h.byId.get('gpu-users-tbody').textContent, '', 'GPU users DOM must be cleared');
    assert.equal(h.byId.get('ov-counts').hidden, true, 'Overview counts hidden');
    assert.equal(h.byId.get('ov-btn-open-web').hidden, true, 'Overview Open MeshHarbor hidden');
    assert.equal(h.byId.get('ov-exit-card').hidden, true, 'Overview exit card hidden');
    assert.equal(h.byId.get('ov-dns').hidden, true, 'Overview DNS hidden');
    assert.equal(h.byId.get('ov-name').textContent, '—');
    assert.equal(h.byId.get('ov-ip').textContent, '—');
    assert.equal(h.byId.get('ov-link').textContent, 'Not signed in');
    assert.equal(h.byId.get('cfg-rows').children.length, 0, 'Settings config rows cleared');
    assert.equal(h.byId.get('rename-input').value, '', 'Settings rename input cleared');
    assert.equal(h.byId.get('cfg-restart-bar').hidden, true, 'Settings restart bar cleared');
    assert.equal(h.byId.get('st-rename-card').hidden, true, 'Settings rename card hidden when signed out');
    assert.equal(h.byId.get('st-cfg-card').hidden, true, 'Settings config card hidden when signed out');
    assert.equal(h.byId.get('enroll-result').hidden, true, 'Onboarding enroll-result hidden');
    assert.equal(h.byId.get('acc-received-list').children.length, 0, 'Received shares cleared');
    assert.equal(h.byId.get('acc-sent-list').children.length, 0, 'Sent shares cleared');
    assert.equal(h.byId.get('account-error').hidden, true, 'Account error cleared');

    // Monotonic revision guard: an older snapshot (revision 9 < 11) MUST be discarded!
    const appliedOld = h.win.MeshHarbor.applyAuthSnapshot(makeSnapshot({ revision: 9, auth_epoch: 1, signed_in: true }));
    assert.equal(appliedOld, false, 'Older revision snapshot must be discarded');
    assert.equal(h.win.MeshHarbor.isPersonalSignedIn(), false);

    // Transition A -> C: sign back in!
    const signInSnap = makeSnapshot({
      revision: 12,
      auth_epoch: 3,
      signed_in: true,
      account: { email: 'bob@example.com', server_url: 'https://mesh.example', tenant_id: 'tttt2', agent_id: 'bbbb2' },
      status: makeStatus({ agent_id: 'bbbb2', tenant_id: 'tttt2', device_name: 'bob-laptop' }),
    });
    dvReply = {
      available: true,
      status: {
        node_id: 'bbbb2', name: 'bob-laptop', version: '0.6.0', connected: true, overlay_ip: '100.64.0.99',
        personal_enrolled: true,
        orgs: [{ label: 'primary', agent_id: 'bbbb2', primary: true, enabled: true, connected: true, temporary: false }],
      },
      peers: [],
    };
    h.emitTauriEvent('meshharbor:auth-changed', signInSnap);
    await flush();
    assert.equal(h.win.MeshHarbor.isPersonalSignedIn(), true, 'A -> C must sign in');
    assert.equal(h.navLinks.devices.hidden, false);
    assert.equal(h.navLinks.account.hidden, false);
    assert.equal(h.byId.get('sb-account-label').textContent, 'bob@example.com');
    assert.equal(h.byId.get('conn-label').textContent, 'Connected');
  }

  // 2. State D -> B (Logout with active invitations) + B -> D + Per-Grant Pill Accuracy + Transient Invite Error + Welcome Check.
  {
    let accountSnap = makeSnapshot({
      revision: 20,
      auth_epoch: 5,
      signed_in: true,
      has_invitations: true,
      status: makeStatus({ has_invitations: true }),
    });
    let dvReply = {
      available: true,
      status: {
        node_id: 'aaaa11111111111111111111',
        name: 'alice-laptop',
        version: '0.6.0',
        connected: true,
        personal_enrolled: true,
        orgs: [
          { label: 'primary', agent_id: 'aaaa11111111111111111111', primary: true, enabled: true, connected: true, temporary: false },
          // Temporary org 1 is connected, Temporary org 2 is NOT connected!
          { label: 'inv-1', agent_id: 'temp-aid-1', primary: false, enabled: true, connected: true, temporary: true },
          { label: 'inv-2', agent_id: 'temp-aid-2', primary: false, enabled: true, connected: false, temporary: true },
        ],
      },
      peers: [],
    };
    let failInvites = false;
    const grants = [
      ['temp-aid-1', { invite_id: 'inv1', inviter: 'Carol', org: 'Lab A', access_until_ms: Date.now() + 7200_000, features: { desktop_view: true } }],
      ['temp-aid-2', { invite_id: 'inv2', inviter: 'Dave', org: 'Lab B', access_until_ms: Date.now() + 7200_000, features: { ssh: true } }],
    ];
    const h = createHarness(async (cmd) => {
      switch (cmd) {
        case 'cmd_launch_intent': return null;
        case 'cmd_account_state': return accountSnap;
        case 'cmd_status': return accountSnap.status;
        case 'cmd_device_view': return dvReply;
        case 'cmd_invitations':
          if (failInvites) throw new Error('temporary pipe busy');
          return { own_account: accountSnap.signed_in, grants };
        case 'cmd_sign_out': {
          const bStatus = makeStatus({
            enrolled: true, personal_enrolled: false, has_invitations: true,
            agent_id: 'temp-aid-1', tenant_id: 't-inv', device_name: 'alice-laptop',
          });
          dvReply = {
            available: true,
            status: {
              node_id: 'temp-aid-1', name: 'alice-laptop', version: '0.6.0',
              connected: true, personal_enrolled: false,
              orgs: [
                { label: 'primary', agent_id: 'temp-aid-1', primary: true, enabled: true, connected: true, temporary: true },
                { label: 'inv-2', agent_id: 'temp-aid-2', primary: false, enabled: true, connected: false, temporary: true },
              ],
            },
            peers: [],
          };
          accountSnap = makeSnapshot({ revision: 21, auth_epoch: 6, signed_in: false, has_invitations: true, status: bStatus });
          return accountSnap;
        }
        default: return null;
      }
    }, '#/overview');

    h.fireDomReady();
    await flush();

    // Verify per-grant invite pills in Overview (State D):
    // Carol (temp-aid-1) is Online; Dave (temp-aid-2) MUST be "Connecting…" (NOT false green Online from personal st.connected!).
    const ovInvRows = h.byId.get('ov-invites-list').children;
    assert.equal(ovInvRows.length, 2);
    assert.equal(ovInvRows[0].children[1].textContent, 'Online');
    assert.equal(ovInvRows[1].children[1].textContent, 'Connecting…', 'Disconnected invite must NOT inherit personal primary connected state');

    // Open sign-out confirmation in State D: MUST warn about 2 active invitations & show Manage invitations button!
    h.byId.get('sb-signout-btn').click();
    await flush();
    assert.ok(h.byId.get('sb-signout-body').textContent.includes('2 guest invitation(s)'));
    assert.equal(h.byId.get('sb-signout-manage-invites').hidden, false);

    // Live EN -> zh-CN switch while sign-out modal is open!
    h.win.MeshHarborI18n.setLang('zh-CN', { syncNative: false });
    await flush();
    assert.ok(h.byId.get('sb-signout-body').textContent.includes('2 个访客邀请'), 'Sign-out modal must switch live to zh-CN');
    assert.equal(h.byId.get('sb-signout-confirm').textContent, '退出登录');
    assert.equal(h.byId.get('conn-label').textContent, '已连接');
    // Switch back to EN
    h.win.MeshHarborI18n.setLang('en', { syncNative: false });
    await flush();

    // Confirm D -> B logout!
    h.byId.get('sb-signout-confirm').click();
    await flush();

    assert.equal(h.win.MeshHarbor.isPersonalSignedIn(), false);
    assert.equal(h.win.MeshHarbor.isInvitedOnly(), true);
    assert.equal(h.byId.get('ov-enrolled-chip').textContent, 'Invited-only');
    assert.equal(h.byId.get('conn-label').textContent, 'Guest connected');
    assert.equal(h.byId.get('ov-counts').hidden, true);
    assert.equal(h.byId.get('ov-invites-card').hidden, false, 'Invitations must survive D -> B logout');
    for (const v of ['devices', 'gpu', 'account']) {
      assert.equal(h.navLinks[v].hidden, true);
    }

    // Check Welcome view in State B: MUST NOT treat invited-only as personally enrolled!
    h.win.MeshHarbor.navigate('welcome');
    await flush();
    assert.equal(h.byId.get('wl-dev-enrolled').hidden, true, 'Welcome must NOT treat State B invited-only as personally enrolled');
    assert.equal(h.byId.get('wl-dev-unenrolled').hidden, false);

    // Check Onboarding held invitations live pill update via deviceView + transient refresh error preservation!
    h.win.MeshHarbor.navigate('onboarding');
    await flush();
    const heldCards = h.byId.get('held-invitations').children;
    assert.equal(heldCards.length, 2);
    assert.equal(heldCards[0].children[0].children[1].textContent, 'Online');
    assert.equal(heldCards[1].children[0].children[1].textContent, 'Connecting…');

    // Now inv-2 comes online on the 2s deviceView poll -> pill updates LIVE in place!
    dvReply = {
      ...dvReply,
      status: {
        ...dvReply.status,
        orgs: [
          { label: 'primary', agent_id: 'temp-aid-1', primary: true, enabled: true, connected: true, temporary: true },
          { label: 'inv-2', agent_id: 'temp-aid-2', primary: false, enabled: true, connected: true, temporary: true },
        ],
      },
    };
    await h.win.MeshHarbor.refreshDeviceView();
    await flush();
    assert.equal(heldCards[1].children[0].children[1].textContent, 'Online', 'on(deviceView) must update held invite pill live');

    // Transient cmd_invitations error must preserve existing cards and show inline warning!
    failInvites = true;
    h.byId.get('refresh-invitations').click();
    await flush();
    assert.equal(h.byId.get('held-invitations').children.length, 2, 'Transient refresh error must NOT wipe held invitation cards');
    assert.equal(h.byId.get('held-invitations-warn').hidden, false);
    failInvites = false;

    // Transition B -> D: sign in while keeping invitations!
    const snapD = makeSnapshot({
      revision: 22, auth_epoch: 7, signed_in: true, has_invitations: true,
      account: { email: 'alice@example.com', server_url: 'https://mesh.example', tenant_id: 't1', agent_id: 'a-new' },
      status: makeStatus({ has_invitations: true, agent_id: 'a-new', tenant_id: 't1' }),
    });
    h.win.MeshHarbor.applyAuthSnapshot(snapD);
    await flush();
    assert.equal(h.win.MeshHarbor.isPersonalSignedIn(), true, 'B -> D must unlock personal state');
    assert.equal(h.win.MeshHarbor.isInvitedOnly(), false);
    assert.equal(h.navLinks.devices.hidden, false);
    assert.equal(h.byId.get('ob-switch-card').hidden, false, 'Onboarding Switch account card must show in State D');
  }

  // 3. Account Switch (C -> C' and D -> D'): wipe Account A caches & reject late Account A responses after auth_epoch bump!
  {
    let resolveLateDevicesA;
    let resolveLateGpuA;
    let resolveLateCfgA;
    let accountSnap = makeSnapshot({
      revision: 30, auth_epoch: 10, signed_in: true,
      account: { email: 'account-a@example.com', server_url: 'https://mesh.example', tenant_id: 'tenant-a', agent_id: 'agent-a' },
      status: makeStatus({ agent_id: 'agent-a', tenant_id: 'tenant-a', device_name: 'host-a' }),
    });
    let dvReply = {
      available: true,
      status: {
        node_id: 'agent-a', name: 'host-a', version: '0.6.0', connected: true, personal_enrolled: true,
        orgs: [{ label: 'primary', agent_id: 'agent-a', primary: true, enabled: true, connected: true, temporary: false }],
      },
      peers: [],
    };
    let devReqCount = 0;
    let gpuReqCount = 0;
    let cfgReqCount = 0;

    const h = createHarness(async (cmd) => {
      switch (cmd) {
        case 'cmd_launch_intent': return null;
        case 'cmd_account_state': return accountSnap;
        case 'cmd_status': return accountSnap.status;
        case 'cmd_device_view': return dvReply;
        case 'cmd_invitations': return { own_account: true, grants: [] };
        case 'cmd_devices':
          devReqCount += 1;
          if (devReqCount === 1) {
            return new Promise((r) => { resolveLateDevicesA = r; });
          }
          return {
            items: [{ id: 'bbbb22222222222222222222', kind: 'agent', name: 'account-b-server', presence: 'online' }],
            total: 1, page: 1, per_page: 25, total_pages: 1,
          };
        case 'cmd_mesh': return { enabled: false, nodes: [], edges: [] };
        case 'cmd_gpu_fleet':
          gpuReqCount += 1;
          if (gpuReqCount === 1) {
            return new Promise((r) => { resolveLateGpuA = r; });
          }
          return {
            summary: { hosts_online: 1, hosts_total: 1, gpus_free: 1, gpus_total: 1, gpus_busy: 0, gpus_held_idle: 0, gpus_fault: 0, gpus_warning: 0, fault_hosts: 0 },
            hosts: [{
              agent_id: 'bbbb22222222222222222222', name: 'account-b-gpu', is_online: true, freshness: 'fresh', status: 'ok',
              free_count: 1, total_count: 1,
              gpus: [{ idx: 0, uuid: 'GPU-B-0', name: 'H100', state: 'free', util_pct: 0, mem_used_mb: 0, mem_total_mb: 81920 }],
            }],
          };
        case 'cmd_config_entries':
          cfgReqCount += 1;
          if (cfgReqCount === 1) {
            return new Promise((r) => { resolveLateCfgA = r; });
          }
          return [{ key: 'account_b_key', value: 'true', default: 'false', kind: 'bool', description: 'B setting' }];
        case 'cmd_switch_account_start':
          return { user_code: 'BCDFG-HJKLM', url: 'https://mesh.example/device-login?code=BCDFG-HJKLM', opened: true };
        case 'cmd_switch_account_wait': {
          dvReply = {
            available: true,
            status: {
              node_id: 'agent-b', name: 'host-b', version: '0.6.0', connected: true, personal_enrolled: true,
              orgs: [{ label: 'primary', agent_id: 'agent-b', primary: true, enabled: true, connected: true, temporary: false }],
            },
            peers: [],
          };
          accountSnap = makeSnapshot({
            revision: 31, auth_epoch: 11, signed_in: true,
            account: { email: 'account-b@example.com', server_url: 'https://mesh.example', tenant_id: 'tenant-b', agent_id: 'agent-b' },
            status: makeStatus({ agent_id: 'agent-b', tenant_id: 'tenant-b', device_name: 'host-b' }),
          });
          return accountSnap;
        }
        default: return null;
      }
    }, '#/devices');

    h.fireDomReady();
    await flush();
    assert.ok(resolveLateDevicesA, 'Account A cmd_devices should be in flight');

    // Trigger in-flight GPU and Settings requests for Account A too.
    h.win.MeshHarbor.navigate('gpu');
    await flush();
    assert.ok(resolveLateGpuA, 'Account A cmd_gpu_fleet should be in flight');

    h.win.MeshHarbor.navigate('settings');
    await flush();
    assert.ok(resolveLateCfgA, 'Account A cmd_config_entries should be in flight');

    h.win.MeshHarbor.navigate('devices');
    await flush();

    // Switch account via sidebar Switch account… button (C -> C')!
    h.byId.get('sb-switch-btn').click();
    await flush();

    assert.equal(h.byId.get('sb-account-label').textContent, 'account-b@example.com');
    assert.equal(h.win.MeshHarbor.get('authEpoch'), 11);

    // Now resolve ALL late Account A responses AFTER switch to Account B!
    resolveLateDevicesA({
      items: [{ id: 'aaaa99999999999999999999', kind: 'agent', name: 'SECRET-ACCOUNT-A-HOST', presence: 'online' }],
      total: 1, page: 1, per_page: 25, total_pages: 1,
    });
    resolveLateGpuA({
      summary: { hosts_online: 1, hosts_total: 1, gpus_free: 1, gpus_total: 1, gpus_busy: 0, gpus_held_idle: 0, gpus_fault: 0, gpus_warning: 0, fault_hosts: 0 },
      hosts: [{
        agent_id: 'aaaa99999999999999999999', name: 'SECRET-ACCOUNT-A-GPU', is_online: true, freshness: 'fresh', status: 'ok',
        free_count: 1, total_count: 1,
        gpus: [{ idx: 0, uuid: 'GPU-SECRET-A', name: 'A100', state: 'busy', util_pct: 99, mem_used_mb: 70000, mem_total_mb: 81920 }],
      }],
    });
    resolveLateCfgA([{ key: 'secret_account_a_key', value: 'true', default: 'false', kind: 'bool', description: 'A setting' }]);
    await flush();

    // Verify ZERO Account A data leaked into Account B's rendered state!
    const lastGridRows = h.gridRenders[h.gridRenders.length - 1] || [];
    assert.ok(
      !lastGridRows.some((r) => r.name === 'SECRET-ACCOUNT-A-HOST'),
      'Late Account A cmd_devices response must NEVER render in Account B',
    );
    assert.ok(
      !collectText(h.byId.get('gpu-hosts')).includes('SECRET-ACCOUNT-A-GPU'),
      'Late Account A cmd_gpu_fleet response must NEVER render in Account B',
    );
    assert.ok(
      !collectText(h.byId.get('cfg-rows')).includes('secret_account_a_key'),
      'Late Account A cmd_config_entries response must NEVER render in Account B',
    );

    // Transition D -> D' (switch with active invitations): verify epoch bump resets & preserves invitations!
    const snapDPrime = makeSnapshot({
      revision: 32, auth_epoch: 12, signed_in: true, has_invitations: true,
      account: { email: 'account-c@example.com', server_url: 'https://mesh.example', tenant_id: 'tenant-c', agent_id: 'agent-c' },
      status: makeStatus({ has_invitations: true, agent_id: 'agent-c', tenant_id: 'tenant-c', device_name: 'host-c' }),
    });
    h.win.MeshHarbor.applyAuthSnapshot(snapDPrime);
    await flush();
    assert.equal(h.byId.get('sb-account-label').textContent, 'account-c@example.com');
    assert.equal(h.win.MeshHarbor.get('authEpoch'), 12);

    // Live EN -> zh-CN switch checks on signed-in sidebar controls!
    h.win.MeshHarborI18n.setLang('zh-CN', { syncNative: false });
    await flush();
    assert.equal(h.byId.get('sb-switch-btn').textContent, '切换账号…');
    assert.equal(h.byId.get('sb-signout-btn').textContent, '退出登录…');
    h.win.MeshHarborI18n.setLang('en', { syncNative: false });
    await flush();
    assert.equal(h.byId.get('sb-switch-btn').textContent, 'Switch account…');
    assert.equal(h.byId.get('sb-signout-btn').textContent, 'Sign out…');
  }

  // 4. Monotonic (identity_epoch, revision) guard + Standby <-> Invited-only immediate transitions (no stickiness).
  {
    let currentStatus = makeStatus({
      enrolled: false, personal_enrolled: false, has_invitations: false,
      agent_id: '', tenant_id: '', server_url: '', device_name: '',
    });
    let dvReply = {
      available: true,
      status: { node_id: '', name: '', version: '0.6.0', connected: false, personal_enrolled: false, orgs: [] },
      peers: [],
    };
    const initialSnap = makeSnapshot({
      revision: 20, identity_epoch: 5, auth_epoch: 5, signed_in: false, invitations_count: 0,
      status: currentStatus,
    });
    let resetCount = 0;
    const h = createHarness(async (cmd) => {
      switch (cmd) {
        case 'cmd_launch_intent': return null;
        case 'cmd_account_state': return initialSnap;
        case 'cmd_status': return currentStatus;
        case 'cmd_device_view': return dvReply;
        case 'cmd_invitations': return { own_account: false, grants: [] };
        default: return null;
      }
    }, '#/overview');
    h.win.MeshHarbor.on('identityReset', () => { resetCount += 1; });
    h.fireDomReady();
    await flush();

    // Monotonic (identity_epoch, revision) checks:
    assert.equal(
      h.win.MeshHarbor.applyAuthSnapshot(makeSnapshot({ identity_epoch: 4, auth_epoch: 4, revision: 99, signed_in: true })),
      false,
      'Lower identity_epoch must be discarded even with higher revision',
    );
    assert.equal(
      h.win.MeshHarbor.applyAuthSnapshot(makeSnapshot({ identity_epoch: 5, auth_epoch: 5, revision: 20, signed_in: true })),
      false,
      'Same identity_epoch with equal revision must be discarded',
    );
    assert.equal(
      h.win.MeshHarbor.applyAuthSnapshot(makeSnapshot({ identity_epoch: 5, auth_epoch: 5, revision: 19, signed_in: true })),
      false,
      'Same identity_epoch with lower revision must be discarded',
    );
    assert.equal(h.win.MeshHarbor.isPersonalSignedIn(), false);
    assert.equal(h.win.MeshHarbor.isInvitedOnly(), false);
    assert.equal(h.byId.get('conn-label').textContent, 'Not signed in');
    assert.equal(h.byId.get('sb-invited-badge').hidden, true);
    assert.equal(h.byId.get('ov-enrolled-chip').textContent, 'Not signed in');

    // Standby (State A) -> Invited-only (State B) via fresh cmd_status (before auth snapshot updates!).
    currentStatus = makeStatus({
      enrolled: true, personal_enrolled: false, has_invitations: true,
      agent_id: 'temp-1', tenant_id: 't-inv', device_name: 'lab-node',
    });
    dvReply = {
      available: true,
      status: {
        node_id: 'temp-1', name: 'lab-node', version: '0.6.0', connected: true, personal_enrolled: false,
        orgs: [{ label: 'primary', agent_id: 'temp-1', primary: true, enabled: true, connected: true, temporary: true }],
      },
      peers: [],
    };
    await h.win.MeshHarbor.refreshStatus();
    await h.win.MeshHarbor.refreshDeviceView();
    await flush();
    assert.equal(h.win.MeshHarbor.isInvitedOnly(), true, 'Standby -> Invited-only must update immediately from fresh status');
    assert.equal(h.byId.get('conn-label').textContent, 'Guest connected');
    assert.equal(h.byId.get('sb-invited-badge').hidden, false);
    assert.equal(h.byId.get('sb-invited-badge').textContent, 'Temporary access only');
    assert.equal(h.byId.get('ov-enrolled-chip').textContent, 'Invited-only');

    // Live zh-CN check on invited-only sidebar badge & status!
    h.win.MeshHarborI18n.setLang('zh-CN', { syncNative: false });
    await flush();
    assert.equal(h.byId.get('sb-invited-badge').textContent, '仅临时受邀访问');
    assert.equal(h.byId.get('conn-label').textContent, '访客已连接');
    h.win.MeshHarborI18n.setLang('en', { syncNative: false });
    await flush();

    // Invited-only (State B) -> Standby (State A) via fresh cmd_status after final leave!
    currentStatus = makeStatus({
      enrolled: false, personal_enrolled: false, has_invitations: false,
      agent_id: '', tenant_id: '', server_url: '', device_name: '',
    });
    dvReply = {
      available: true,
      status: { node_id: '', name: '', version: '0.6.0', connected: false, personal_enrolled: false, orgs: [] },
      peers: [],
    };
    await h.win.MeshHarbor.refreshStatus();
    await h.win.MeshHarbor.refreshDeviceView();
    await flush();
    assert.equal(h.win.MeshHarbor.isInvitedOnly(), false, 'Invited-only -> Standby must NOT stay stuck on old snapshot');
    assert.equal(h.byId.get('conn-label').textContent, 'Not signed in');
    assert.equal(h.byId.get('sb-invited-badge').hidden, true);
    assert.equal(h.byId.get('ov-enrolled-chip').textContent, 'Not signed in');

    // Standby -> Invited-only -> Standby via meshharbor:auth-changed with invitations_count only (no embedded status)!
    h.emitTauriEvent('meshharbor:auth-changed', {
      identity_epoch: 5, revision: 21, signed_in: false, invitations_count: 1, mode: 'invited_only',
    });
    await flush();
    assert.equal(h.win.MeshHarbor.isInvitedOnly(), true, 'auth-changed invitations_count=1 must switch to Invited-only');
    h.emitTauriEvent('meshharbor:auth-changed', {
      identity_epoch: 5, revision: 22, signed_in: false, invitations_count: 0, mode: 'standby',
    });
    await flush();
    assert.equal(h.win.MeshHarbor.isInvitedOnly(), false, 'auth-changed invitations_count=0 must return to Standby');

    // Advancing identity_epoch even with lower revision MUST apply and fire identityReset!
    const beforeReset = resetCount;
    assert.equal(
      h.win.MeshHarbor.applyAuthSnapshot(makeSnapshot({ identity_epoch: 6, auth_epoch: 6, revision: 1, signed_in: true })),
      true,
      'Higher identity_epoch must apply even if revision resets',
    );
    assert.equal(resetCount, beforeReset + 1, 'Advancing identity_epoch must fire identityReset');
  }

  // 5. Stale sign-out confirmation modal auto-closed on identityReset + expectedEpoch/expectedDeviceId + stale & reload_pending responses.
  {
    const signOutCalls = [];
    let signOutReply = null;
    const snapA = makeSnapshot({
      revision: 1, identity_epoch: 10, auth_epoch: 10, signed_in: true, device_id: 'dev-a',
      account: { email: 'alice@example.com', server_url: 'https://mesh.example', tenant_id: 'ta', agent_id: 'dev-a' },
      status: makeStatus({ agent_id: 'dev-a', tenant_id: 'ta', device_name: 'alice-box' }),
    });
    const h = createHarness(async (cmd, payload) => {
      switch (cmd) {
        case 'cmd_launch_intent': return null;
        case 'cmd_account_state': return snapA;
        case 'cmd_status': return snapA.status;
        case 'cmd_device_view': return { available: true, status: { node_id: 'dev-a', connected: true, personal_enrolled: true, orgs: [] }, peers: [] };
        case 'cmd_invitations': return { own_account: true, grants: [] };
        case 'cmd_sign_out':
          signOutCalls.push(payload);
          return signOutReply;
        default: return null;
      }
    }, '#/overview');
    h.fireDomReady();
    await flush();

    // Open sign-out modal for Account A, then switch to Account B from tray -> modal MUST close immediately!
    h.byId.get('sb-signout-btn').click();
    await flush();
    assert.equal(h.byId.get('sb-signout-modal').hidden, false);
    assert.ok(h.byId.get('sb-signout-account').textContent.includes('alice@example.com'));

    const snapB = makeSnapshot({
      revision: 2, identity_epoch: 11, auth_epoch: 11, signed_in: true, device_id: 'dev-b',
      server_url: 'https://mesh-b.example',
      config_generation: 'gen-b-1',
      account: { email: 'bob@example.com', server_url: 'https://mesh-b.example', tenant_id: 'tb', agent_id: 'dev-b' },
      status: makeStatus({ agent_id: 'dev-b', tenant_id: 'tb', server_url: 'https://mesh-b.example', device_name: 'bob-box' }),
    });
    h.emitTauriEvent('meshharbor:auth-changed', snapB);
    await flush();
    assert.equal(h.byId.get('sb-signout-modal').hidden, true, 'Sign-out modal MUST auto-close when identity_epoch changes');
    assert.equal(h.win.MeshHarbor.get('auth').config_generation, 'gen-b-1');

    // Open sign-out modal for Account B -> if config_generation rotates on same epoch, modal auto-closes!
    h.byId.get('sb-signout-btn').click();
    await flush();
    assert.equal(h.byId.get('sb-signout-modal').hidden, false);
    h.emitTauriEvent('meshharbor:auth-changed', makeSnapshot({
      revision: 3, identity_epoch: 11, auth_epoch: 11, signed_in: true, device_id: 'dev-b',
      server_url: 'https://mesh-b.example',
      config_generation: 'gen-b-2',
      account: snapB.account,
      status: snapB.status,
    }));
    await flush();
    assert.equal(h.byId.get('sb-signout-modal').hidden, true, 'Sign-out modal MUST auto-close when config_generation rotates');

    // Re-open sign-out modal for Account B (gen-b-2) and confirm -> backend reports stale: true with Account C snapshot!
    h.byId.get('sb-signout-btn').click();
    await flush();
    assert.equal(h.byId.get('sb-signout-modal').hidden, false);
    const snapC = makeSnapshot({
      revision: 4, identity_epoch: 12, auth_epoch: 12, signed_in: true, device_id: 'dev-c',
      server_url: 'https://mesh-c.example',
      config_generation: 'gen-c-1',
      account: { email: 'carol@example.com', server_url: 'https://mesh-c.example', tenant_id: 'tc', agent_id: 'dev-c' },
      status: makeStatus({ agent_id: 'dev-c', tenant_id: 'tc', server_url: 'https://mesh-c.example', device_name: 'carol-box' }),
    });
    signOutReply = { signed_out: false, stale: true, reload_pending: false, snapshot: snapC };
    h.byId.get('sb-signout-confirm').click();
    await flush();

    assert.deepEqual({ ...signOutCalls[0] }, {
      expectedEpoch: 11,
      expectedDeviceId: 'dev-b',
      expectedServerUrl: 'https://mesh-b.example',
      expectedGeneration: 'gen-b-2',
    });
    assert.equal(h.byId.get('sb-signout-modal').hidden, true);
    assert.equal(h.byId.get('sb-signout-error').hidden, true, 'stale: true must close cleanly without error');
    assert.equal(h.byId.get('sb-account-label').textContent, 'carol@example.com', 'stale: true must apply returned snapshot');

    // Open sign-out modal for Account C and confirm -> backend returns signed_out: true, reload_pending: true!
    h.byId.get('sb-signout-btn').click();
    await flush();
    const standbyC = makeSnapshot({
      revision: 5, identity_epoch: 13, auth_epoch: 13, signed_in: false, reload_pending: true,
      status: makeStatus({ enrolled: false, personal_enrolled: false, has_invitations: false, agent_id: '', tenant_id: '' }),
    });
    signOutReply = { signed_out: true, stale: false, reload_pending: true, snapshot: standbyC };
    h.byId.get('sb-signout-confirm').click();
    await flush();

    assert.deepEqual({ ...signOutCalls[1] }, {
      expectedEpoch: 12,
      expectedDeviceId: 'dev-c',
      expectedServerUrl: 'https://mesh-c.example',
      expectedGeneration: 'gen-c-1',
    });
    assert.equal(h.win.MeshHarbor.isPersonalSignedIn(), false, 'Personal access must close immediately on reload_pending');
    assert.equal(h.navLinks.devices.hidden, true);
    assert.equal(h.byId.get('sb-account-notice').hidden, false, 'reload_pending must surface non-blocking notice');
    assert.ok(h.byId.get('sb-account-notice').textContent.includes('Finishing disconnection'));

    // Live EN -> zh-CN re-translation of reload-pending notice!
    h.win.MeshHarborI18n.setLang('zh-CN', { syncNative: false });
    await flush();
    assert.ok(h.byId.get('sb-account-notice').textContent.includes('正在完成断开连接'));
    h.win.MeshHarborI18n.setLang('en', { syncNative: false });
    await flush();

    // Subsequent snapshot with reload_pending: false MUST auto-clear the sidebar reload-pending notice!
    h.emitTauriEvent('meshharbor:auth-changed', makeSnapshot({
      revision: 6, identity_epoch: 13, auth_epoch: 13, signed_in: false, reload_pending: false,
      status: standbyC.status,
    }));
    await flush();
    assert.equal(h.byId.get('sb-account-notice').hidden, true, 'reload_pending: false snapshot must auto-clear sidebar reload notice');
    assert.equal(h.byId.get('sb-account-notice').textContent, '');

    // Signed-in snapshot with reload_pending: true shows general reload-pending notice (not "Signed out"), and clears on false!
    h.emitTauriEvent('meshharbor:auth-changed', makeSnapshot({
      revision: 7, identity_epoch: 14, auth_epoch: 14, signed_in: true, reload_pending: true,
      account: snapC.account, status: snapC.status,
    }));
    await flush();
    assert.equal(h.byId.get('sb-account-notice').hidden, false);
    assert.ok(!h.byId.get('sb-account-notice').textContent.includes('Signed out'), 'Signed-in reload_pending must not claim Signed out');
    assert.ok(h.byId.get('sb-account-notice').textContent.includes('finishing reload'));
    h.win.MeshHarborI18n.setLang('zh-CN', { syncNative: false });
    await flush();
    assert.ok(h.byId.get('sb-account-notice').textContent.includes('后台服务正在完成重载'));
    h.win.MeshHarborI18n.setLang('en', { syncNative: false });
    await flush();
    h.emitTauriEvent('meshharbor:auth-changed', makeSnapshot({
      revision: 8, identity_epoch: 14, auth_epoch: 14, signed_in: true, reload_pending: false,
      account: snapC.account, status: snapC.status,
    }));
    await flush();
    assert.equal(h.byId.get('sb-account-notice').hidden, true);
  }

  // 6. Browser-open failure on sidebar & tray switch-account + Copy URL/Code + live meshharbor:lang re-translation of prompts & errors.
  {
    let resolveSwitchWait;
    const snap = makeSnapshot({
      revision: 1, identity_epoch: 1, auth_epoch: 1, signed_in: true, device_id: 'dev-1',
      account: { email: 'alice@example.com', server_url: 'https://mesh.example', tenant_id: 't1', agent_id: 'dev-1' },
      status: makeStatus({ agent_id: 'dev-1', tenant_id: 't1', device_name: 'alice-box' }),
    });
    const h = createHarness(async (cmd) => {
      switch (cmd) {
        case 'cmd_launch_intent': return null;
        case 'cmd_account_state': return snap;
        case 'cmd_status': return snap.status;
        case 'cmd_device_view': return { available: true, status: { node_id: 'dev-1', connected: true, personal_enrolled: true, orgs: [] }, peers: [] };
        case 'cmd_invitations': return { own_account: true, grants: [] };
        case 'cmd_switch_account_start':
          return {
            user_code: 'BCDFG-HJKLM',
            url: 'https://mesh.example/device-login?code=BCDFG-HJKLM',
            opened: false,
          };
        case 'cmd_switch_account_wait':
          return new Promise((r) => { resolveSwitchWait = r; });
        default: return null;
      }
    }, '#/onboarding');
    h.fireDomReady();
    await flush();

    // Sidebar switch-account when browser launch fails (opened: false):
    h.byId.get('sb-switch-btn').click();
    await flush();
    assert.equal(h.byId.get('sb-account-progress').hidden, false);
    assert.equal(h.byId.get('sb-approval-manual').hidden, false, 'Manual approval URL/code must surface when browser open fails');
    assert.equal(h.byId.get('sb-approval-code').textContent, 'BCDFG-HJKLM');
    assert.equal(h.byId.get('sb-approval-url').textContent, 'https://mesh.example/device-login?code=BCDFG-HJKLM');
    assert.ok(h.byId.get('sb-account-progress-text').textContent.includes('Could not open browser'));

    // Copy URL & Copy Code buttons:
    h.byId.get('sb-approval-copy-url').click();
    await flush();
    assert.equal(h.clipboardWrites[0], 'https://mesh.example/device-login?code=BCDFG-HJKLM');
    assert.equal(h.byId.get('sb-approval-copy-feedback').textContent, 'Link copied.');

    // Live EN -> zh-CN switch while sidebar approval prompt & copy feedback are visible!
    h.win.MeshHarborI18n.setLang('zh-CN', { syncNative: false });
    await flush();
    assert.ok(h.byId.get('sb-account-progress-text').textContent.includes('无法自动打开浏览器'));
    assert.equal(h.byId.get('sb-approval-copy-url').textContent, '复制链接');
    assert.equal(h.byId.get('sb-approval-copy-code').textContent, '复制验证码');
    assert.equal(h.byId.get('sb-approval-copy-feedback').textContent, '链接已复制。');

    // Finish sidebar switch wait to clear local approval, then test tray-initiated pending approval via snapshot!
    resolveSwitchWait(makeSnapshot({
      revision: 2, identity_epoch: 1, auth_epoch: 1, signed_in: true, device_id: 'dev-1',
      account: snap.account, status: snap.status,
    }));
    await flush();

    h.win.MeshHarborI18n.setLang('en', { syncNative: false });
    await flush();
    h.emitTauriEvent('meshharbor:auth-changed', makeSnapshot({
      revision: 3, identity_epoch: 1, auth_epoch: 1, signed_in: true, device_id: 'dev-1',
      account: snap.account, status: snap.status,
      operation: { op_id: 91, id: 'switch-91', kind: 'switch', stage: 'awaiting_browser' },
      pending_user_code: 'NPRST-VWXYZ',
      pending_verification_url: 'https://mesh.example/device-login?code=NPRST-VWXYZ',
      pending_browser_open_failed: true,
    }));
    await flush();
    assert.equal(h.byId.get('sb-approval-manual').hidden, false, 'Tray switch browser failure must surface in sidebar');
    assert.equal(h.byId.get('sb-approval-code').textContent, 'NPRST-VWXYZ');
    assert.equal(h.byId.get('sb-approval-url').textContent, 'https://mesh.example/device-login?code=NPRST-VWXYZ');
    assert.equal(h.byId.get('ob-switch-pending').hidden, false, 'Tray switch pending approval must also surface in Onboarding');
    assert.ok(collectText(h.byId.get('ob-switch-pending')).includes('NPRST-VWXYZ'));
    assert.ok(collectText(h.byId.get('ob-switch-pending')).includes('Could not open your browser'));

    // Trigger an onboarding join error and toggle EN -> zh-CN -> verify BOTH pending approval AND error re-translate live!
    h.byId.get('join-code').value = 'bad';
    h.byId.get('btn-join').click();
    await flush();
    assert.equal(h.byId.get('join-feedback').hidden, false);
    assert.ok(h.byId.get('join-feedback').textContent.includes('8 digits'));

    h.win.MeshHarborI18n.setLang('zh-CN', { syncNative: false });
    await flush();
    assert.ok(collectText(h.byId.get('ob-switch-pending')).includes('无法自动打开浏览器'), 'Onboarding pending approval must re-translate live');
    assert.ok(h.byId.get('join-feedback').textContent.includes('8 位数字'), 'Onboarding join error must re-translate live');
    h.win.MeshHarborI18n.setLang('en', { syncNative: false });
    await flush();
  }

  // 7. EditInviteFeatures cleanup_pending retryable UI state (never claims local removal succeeded).
  {
    let grants = [
      ['temp-aid-1', {
        invite_id: 'aaaaaaaaaaaaaaaaaaaaaaaa',
        inviter: 'Carol',
        org: 'Lab A',
        access_until_ms: Date.now() + 7200_000,
        features: { desktop_view: true, ssh: true },
        features_revision: 1,
      }],
    ];
    let leaveCalls = 0;
    const h = createHarness(async (cmd, payload) => {
      switch (cmd) {
        case 'cmd_launch_intent': return null;
        case 'cmd_account_state':
          return makeSnapshot({
            revision: 1, identity_epoch: 1, auth_epoch: 1, signed_in: false,
            invitations_count: grants.length,
            status: makeStatus({ enrolled: grants.length > 0, personal_enrolled: false, has_invitations: grants.length > 0 }),
          });
        case 'cmd_status':
          return makeStatus({ enrolled: grants.length > 0, personal_enrolled: false, has_invitations: grants.length > 0 });
        case 'cmd_device_view':
          return {
            available: true,
            status: {
              node_id: grants.length ? 'temp-aid-1' : '',
              connected: grants.length > 0,
              personal_enrolled: false,
              orgs: grants.length ? [{ label: 'primary', agent_id: 'temp-aid-1', primary: true, enabled: true, connected: true, temporary: true }] : [],
            },
            peers: [],
          };
        case 'cmd_invitations':
          return { own_account: false, grants };
        case 'cmd_invite_features':
          return {
            cleanup_pending: true,
            enrollment_removed: false,
            message: 'config write permission denied',
          };
        case 'cmd_leave':
          leaveCalls += 1;
          assert.equal(payload.inviteId, 'aaaaaaaaaaaaaaaaaaaaaaaa');
          grants = [];
          return { left: true };
        default: return null;
      }
    }, '#/onboarding');
    h.fireDomReady();
    await flush();

    // Find the Save button inside the first held invitation card and click it.
    function findButtons(node, out = []) {
      if (!node || typeof node !== 'object') return out;
      if (node.tagName === 'BUTTON') out.push(node);
      for (const ch of node.children || []) findButtons(ch, out);
      return out;
    }
    const cardBefore = h.byId.get('held-invitations').children[0];
    assert.ok(cardBefore, 'Held invitation card should render');
    const saveBtn = findButtons(cardBefore).find((b) => b.textContent.includes('Save features'));
    assert.ok(saveBtn, 'Save features button should exist');
    saveBtn.click();
    await flush();

    // Verify card is STILL visible, warning banner is displayed, and retry button is offered!
    assert.equal(h.byId.get('held-invitations').children.length, 1, 'Card must stay visible on cleanup_pending');
    assert.equal(h.byId.get('held-invitations-warn').hidden, false);
    assert.ok(h.byId.get('held-invitations-warn').textContent.includes('local configuration cleanup failed'));
    assert.ok(!h.byId.get('held-invitations-warn').textContent.includes('Permissions updated'));
    const cardAfter = h.byId.get('held-invitations').children[0];
    assert.equal(cardAfter.children[0].children[1].textContent, 'Cleanup pending');
    assert.ok(collectText(cardAfter).includes('config write permission denied'));
    let retryBtn = findButtons(cardAfter).find((b) => b.textContent === 'Retry leave / remove');
    assert.ok(retryBtn, 'Retry leave / remove button must be rendered on cleanup_pending');

    // Toggle to zh-CN and verify warning + retry button re-translate live!
    h.win.MeshHarborI18n.setLang('zh-CN', { syncNative: false });
    await flush();
    assert.ok(h.byId.get('held-invitations-warn').textContent.includes('本机配置清理失败'));
    const cardZh = h.byId.get('held-invitations').children[0];
    retryBtn = findButtons(cardZh).find((b) => b.textContent === '重试退出 / 移除');
    assert.ok(retryBtn, 'Retry leave / remove button must re-translate to zh-CN');

    // Click Retry leave / remove -> cmd_leave succeeds and clears warning!
    retryBtn.click();
    await flush();
    assert.equal(leaveCalls, 1);
    assert.equal(h.byId.get('held-invitations-warn').hidden, true, 'Cleanup warning must clear after retry leave succeeds');
    assert.equal(h.win.MeshHarbor.isInvitedOnly(), false, 'Final leave must transition cleanly back to Standby');
  }

  // 8. Browser approval opId binding across start -> wait / cancel + stale opId rejection guard (sidebar & onboarding).
  {
    const waitPayloads = [];
    const cancelPayloads = [];
    let rejectOldSwitchWait;
    let resolveLoginWait;
    let rejectOldLoginWait;
    let switchStartCount = 0;
    let loginStartCount = 0;

    const snapSignedIn = makeSnapshot({
      revision: 1, identity_epoch: 1, auth_epoch: 1, signed_in: true, device_id: 'dev-1',
      account: { email: 'alice@example.com', server_url: 'https://mesh.example', tenant_id: 't1', agent_id: 'dev-1' },
      status: makeStatus({ agent_id: 'dev-1', tenant_id: 't1', device_name: 'alice-box' }),
    });
    const h = createHarness(async (cmd, payload) => {
      switch (cmd) {
        case 'cmd_launch_intent': return null;
        case 'cmd_account_state': return snapSignedIn;
        case 'cmd_status': return snapSignedIn.status;
        case 'cmd_device_view':
          return { available: true, status: { node_id: 'dev-1', connected: true, personal_enrolled: true, orgs: [] }, peers: [] };
        case 'cmd_invitations': return { own_account: true, grants: [] };
        case 'cmd_switch_account_start':
          switchStartCount += 1;
          return {
            op_id: 100 + switchStartCount,
            user_code: 'BCDFG-HJKLM',
            verification_url: 'https://mesh.example/device-login?code=BCDFG-HJKLM',
            opened: true,
          };
        case 'cmd_switch_account_wait':
          waitPayloads.push({ cmd, payload: { ...payload } });
          return new Promise((_res, rej) => { rejectOldSwitchWait = rej; });
        case 'cmd_login_start':
          loginStartCount += 1;
          return {
            op_id: 200 + loginStartCount,
            user_code: 'NPQRS-TVWXZ',
            verification_url: 'https://mesh.example/device-login?code=NPQRS-TVWXZ',
            opened: true,
          };
        case 'cmd_login_wait':
          waitPayloads.push({ cmd, payload: { ...payload } });
          if (loginStartCount === 1) {
            return new Promise((_res, rej) => { rejectOldLoginWait = rej; });
          }
          return new Promise((res) => { resolveLoginWait = res; });
        case 'cmd_login_cancel':
          cancelPayloads.push({ ...payload });
          return null;
        default: return null;
      }
    }, '#/onboarding');
    h.fireDomReady();
    await flush();

    // A) Sidebar switch start -> wait receives numeric u64 opId, cancel receives numeric u64 opId!
    h.byId.get('sb-switch-btn').click();
    await flush();
    assert.equal(waitPayloads.length, 1);
    assert.equal(waitPayloads[0].cmd, 'cmd_switch_account_wait');
    assert.equal(typeof waitPayloads[0].payload.opId, 'number', 'cmd_switch_account_wait opId must be a JSON number');
    assert.equal(waitPayloads[0].payload.opId, 101, 'cmd_switch_account_wait must receive numeric opId');

    h.byId.get('sb-switch-cancel').click();
    await flush();
    assert.equal(typeof cancelPayloads[0].opId, 'number', 'sidebar cmd_login_cancel opId must be a JSON number');
    assert.deepEqual(cancelPayloads[0], { opId: 101 }, 'sidebar cmd_login_cancel must carry numeric opId');

    // Now simulate an identityReset (sign-out) firing BEFORE the old switch wait rejects with a non-cancel error!
    h.emitTauriEvent('meshharbor:auth-changed', makeSnapshot({
      revision: 2, identity_epoch: 2, auth_epoch: 2, signed_in: false,
      status: makeStatus({ enrolled: false, personal_enrolled: false, has_invitations: false, agent_id: '', tenant_id: '' }),
    }));
    await flush();
    rejectOldSwitchWait(new Error('late timeout from superseded switch'));
    await flush();
    assert.equal(h.byId.get('sb-account-error').hidden, true, 'Late rejection of old switch opId after identityReset must be ignored');

    // B) Onboarding login start -> wait & cancel receive numeric u64 opId, and late rejection after identityReset is ignored!
    h.byId.get('device-name').value = 'my-laptop';
    h.byId.get('btn-login').click();
    await flush();
    assert.equal(waitPayloads.length, 2);
    assert.equal(waitPayloads[1].cmd, 'cmd_login_wait');
    assert.equal(typeof waitPayloads[1].payload.opId, 'number', 'cmd_login_wait opId must be a JSON number');
    assert.equal(waitPayloads[1].payload.opId, 201, 'cmd_login_wait must receive numeric opId');

    // Clicking Cancel sign-in in onboarding sends { opId: 201 }!
    h.byId.get('btn-login').click();
    await flush();
    assert.equal(typeof cancelPayloads[1].opId, 'number', 'onboarding cmd_login_cancel opId must be a JSON number');
    assert.deepEqual(cancelPayloads[1], { opId: 201 }, 'onboarding cmd_login_cancel must carry numeric opId');

    // Suppose an identityReset fires (e.g. tray signed in), then old op rejects late -> must NOT surface stale error!
    h.emitTauriEvent('meshharbor:auth-changed', makeSnapshot({
      revision: 3, identity_epoch: 3, auth_epoch: 3, signed_in: true, device_id: 'dev-3',
      account: { email: 'tray@example.com', server_url: 'https://mesh.example', tenant_id: 't3', agent_id: 'dev-3' },
      status: makeStatus({ agent_id: 'dev-3', tenant_id: 't3', device_name: 'tray-box' }),
    }));
    await flush();
    rejectOldLoginWait(new Error('stale login failure'));
    await flush();
    assert.equal(h.byId.get('enroll-result').hidden, true, 'Late rejection of old login opId after identityReset must NOT show error');

    // C) Tray-initiated pending approval numeric op_id is carried when cancelled from sidebar (even when label `id` is a string)!
    h.emitTauriEvent('meshharbor:auth-changed', makeSnapshot({
      revision: 4, identity_epoch: 3, auth_epoch: 3, signed_in: true, device_id: 'dev-3',
      account: { email: 'tray@example.com', server_url: 'https://mesh.example', tenant_id: 't3', agent_id: 'dev-3' },
      status: makeStatus({ agent_id: 'dev-3', tenant_id: 't3', device_name: 'tray-box' }),
      operation: { op_id: 205, id: 'switch-205', kind: 'switch', stage: 'awaiting_browser' },
      pending_user_code: 'BCDFG-HJKLM',
      pending_verification_url: 'https://mesh.example/device-login?code=BCDFG-HJKLM',
      pending_browser_open_failed: false,
    }));
    await flush();
    h.byId.get('sb-switch-cancel').click();
    await flush();
    assert.equal(typeof cancelPayloads[2].opId, 'number', 'tray cancel opId must be a JSON number');
    assert.deepEqual(cancelPayloads[2], { opId: 205 }, 'Cancelling tray approval from sidebar must pass snapshot numeric op_id');

    // D) Onboarding switch start -> wait & cancel receive numeric u64 opId!
    h.byId.get('btn-switch-account').click();
    await flush();
    assert.equal(waitPayloads.length, 3);
    assert.equal(waitPayloads[2].cmd, 'cmd_switch_account_wait');
    assert.equal(typeof waitPayloads[2].payload.opId, 'number', 'onboarding cmd_switch_account_wait opId must be a JSON number');
    assert.equal(waitPayloads[2].payload.opId, 102, 'onboarding cmd_switch_account_wait must receive numeric opId');

    h.byId.get('btn-switch-account').click();
    await flush();
    assert.equal(typeof cancelPayloads[3].opId, 'number', 'onboarding switch cmd_login_cancel opId must be a JSON number');
    assert.deepEqual(cancelPayloads[3], { opId: 102 }, 'onboarding switch cmd_login_cancel must carry numeric opId');
  }

  // 9. Onboarding reload_pending handling in BOTH cmd_invite_features and cmd_leave with live meshharbor:lang re-translation!
  {
    let grants = [
      ['temp-aid-1', {
        invite_id: 'bbbbbbbbbbbbbbbbbbbbbbbb',
        inviter: 'Eve',
        org: 'Lab Z',
        access_until_ms: Date.now() + 7200_000,
        features: { desktop_view: true, ssh: true },
        features_revision: 2,
      }],
    ];
    let currentSnap = makeSnapshot({
      revision: 1, identity_epoch: 1, auth_epoch: 1, signed_in: false,
      invitations_count: 1, reload_pending: false,
      status: makeStatus({ enrolled: true, personal_enrolled: false, has_invitations: true }),
    });
    const h = createHarness(async (cmd) => {
      switch (cmd) {
        case 'cmd_launch_intent': return null;
        case 'cmd_account_state': return currentSnap;
        case 'cmd_status': return currentSnap.status;
        case 'cmd_device_view':
          return {
            available: true,
            status: {
              node_id: grants.length ? 'temp-aid-1' : '',
              connected: grants.length > 0,
              personal_enrolled: false,
              orgs: grants.length ? [{ label: 'primary', agent_id: 'temp-aid-1', primary: true, enabled: true, connected: true, temporary: true }] : [],
            },
            peers: [],
          };
        case 'cmd_invitations': return { own_account: false, grants };
        case 'cmd_invite_features':
          return {
            invite_id: 'bbbbbbbbbbbbbbbbbbbbbbbb',
            features: 'desktop_view',
            features_revision: 3,
            revocation_pending: false,
            enrollment_removed: false,
            cleanup_pending: false,
            restart_triggered: false,
            reload_pending: true,
            reload_error: 'daemon restarting',
            message: 'Permissions saved',
          };
        case 'cmd_leave':
          grants = [];
          currentSnap = makeSnapshot({
            revision: 3, identity_epoch: 2, auth_epoch: 2, signed_in: false,
            invitations_count: 0, reload_pending: true,
            status: makeStatus({ enrolled: false, personal_enrolled: false, has_invitations: false, agent_id: '', tenant_id: '' }),
          });
          return {
            left: 1,
            signed_out: true,
            reload_pending: true,
            reload_error: 'waiting for standby worker',
            snapshot: currentSnap,
          };
        default: return null;
      }
    }, '#/onboarding');
    h.fireDomReady();
    await flush();

    function findButtons(node, out = []) {
      if (!node || typeof node !== 'object') return out;
      if (node.tagName === 'BUTTON') out.push(node);
      for (const ch of node.children || []) findButtons(ch, out);
      return out;
    }

    // A) cmd_invite_features returns reload_pending: true -> must surface bilingual notice, NOT claim full completion!
    const card1 = h.byId.get('held-invitations').children[0];
    const saveBtn = findButtons(card1).find((b) => b.textContent.includes('Save features'));
    assert.ok(saveBtn);
    saveBtn.click();
    await flush();
    assert.equal(h.byId.get('held-invitations-warn').hidden, false, 'cmd_invite_features reload_pending must show held warning banner');
    assert.ok(h.byId.get('held-invitations-warn').textContent.includes('still finishing reload'));
    assert.ok(h.byId.get('held-invitations-warn').textContent.includes('daemon restarting'));
    assert.ok(!h.byId.get('held-invitations-warn').textContent.includes('Permissions updated'));

    // Live EN -> zh-CN re-translation of cmd_invite_features reload_pending!
    h.win.MeshHarborI18n.setLang('zh-CN', { syncNative: false });
    await flush();
    assert.ok(h.byId.get('held-invitations-warn').textContent.includes('仍在完成重载'), 'invite features reload_pending must re-translate live to zh-CN');
    assert.ok(h.byId.get('held-invitations-warn').textContent.includes('daemon restarting'));
    h.win.MeshHarborI18n.setLang('en', { syncNative: false });
    await flush();

    // Newer snapshot with reload_pending: false clears onboarding reload-pending notice!
    currentSnap = makeSnapshot({
      revision: 2, identity_epoch: 1, auth_epoch: 1, signed_in: false,
      invitations_count: 1, reload_pending: false,
      status: currentSnap.status,
    });
    h.emitTauriEvent('meshharbor:auth-changed', currentSnap);
    await flush();
    assert.equal(h.byId.get('held-invitations-warn').hidden, true, 'Newer reload_pending: false snapshot must clear onboarding reload notice');

    // B) cmd_leave returns reload_pending: true -> must surface bilingual notice (even after identityReset & empty held list)!
    const card2 = h.byId.get('held-invitations').children[0];
    const leaveBtn = findButtons(card2).find((b) => b.textContent === 'Leave invitation');
    const confirmLeaveBtn = findButtons(card2).find((b) => b.textContent === 'Confirm leave');
    assert.ok(leaveBtn && confirmLeaveBtn);
    leaveBtn.click();
    confirmLeaveBtn.click();
    await flush();

    assert.equal(h.byId.get('held-invitations-warn').hidden, false, 'cmd_leave reload_pending must surface held warning banner');
    assert.ok(h.byId.get('held-invitations-warn').textContent.includes('still finishing reload'));
    assert.ok(h.byId.get('held-invitations-warn').textContent.includes('waiting for standby worker'));
    assert.equal(h.byId.get('sb-account-notice').hidden, false, 'Snapshot reload_pending: true from cmd_leave must also show sidebar notice');

    // Live EN -> zh-CN re-translation of cmd_leave reload_pending!
    h.win.MeshHarborI18n.setLang('zh-CN', { syncNative: false });
    await flush();
    assert.ok(h.byId.get('held-invitations-warn').textContent.includes('后台服务仍在完成重载'), 'cmd_leave reload_pending must re-translate live to zh-CN');
    assert.ok(h.byId.get('sb-account-notice').textContent.includes('正在完成断开连接'));
    h.win.MeshHarborI18n.setLang('en', { syncNative: false });
    await flush();

    // Subsequent snapshot with reload_pending: false clears BOTH onboarding AND sidebar notices!
    h.emitTauriEvent('meshharbor:auth-changed', makeSnapshot({
      revision: 4, identity_epoch: 2, auth_epoch: 2, signed_in: false,
      invitations_count: 0, reload_pending: false,
      status: currentSnap.status,
    }));
    await flush();
    assert.equal(h.byId.get('held-invitations-warn').hidden, true, 'cmd_leave reload_pending notice must clear when reload finishes');
    assert.equal(h.byId.get('sb-account-notice').hidden, true, 'sidebar reload_pending notice must clear when reload finishes');
  }

  // 10. Bottom-left status indicator for reauthRequired (authoritative snapshot + fallback cmd_status) with live EN <-> zh-CN switching.
  {
    const reauthStatus = makeStatus({
      enrolled: true,
      personal_enrolled: true,
      has_invitations: false,
      attention: '/etc/meshharbor/re-enroll.required',
      attention_reason: 'auth_rejected',
    });
    const reauthSnap = makeSnapshot({
      revision: 30,
      auth_epoch: 7,
      phase: 'reauthRequired',
      signed_in: false,
      status: reauthStatus,
    });
    const disconnectedDv = {
      available: true,
      status: {
        node_id: 'aaaa11111111111111111111',
        name: 'alice-laptop',
        version: '0.6.0',
        connected: false,
        personal_enrolled: true,
        orgs: [{ label: 'primary', agent_id: 'aaaa11111111111111111111', primary: true, enabled: true, connected: false, temporary: false }],
      },
      peers: [],
    };
    const h = createHarness(async (cmd) => {
      switch (cmd) {
        case 'cmd_launch_intent': return null;
        case 'cmd_account_state': return reauthSnap;
        case 'cmd_status': return reauthStatus;
        case 'cmd_device_view': return disconnectedDv;
        case 'cmd_invitations': return { own_account: false, grants: [] };
        default: return null;
      }
    }, '#/overview');
    h.fireDomReady();
    await flush();

    assert.equal(h.byId.get('conn-dot').className, 'dot dot-warn', 'reauthRequired must use warning dot');
    assert.equal(h.byId.get('conn-label').textContent, 'Sign in again', 'reauthRequired must show Sign in again (EN)');
    assert.notEqual(h.byId.get('conn-label').textContent, 'Server unreachable', 'reauthRequired must never show Server unreachable');
    assert.notEqual(h.byId.get('conn-label').textContent, 'Not signed in', 'reauthRequired must not fall into Not signed in');

    // Live EN -> zh-CN re-translation!
    h.win.MeshHarborI18n.setLang('zh-CN', { syncNative: false });
    await flush();
    assert.equal(h.byId.get('conn-label').textContent, '需要重新登录', 'reauthRequired must live-translate to zh-CN');
    assert.notEqual(h.byId.get('conn-label').textContent, '无法连接服务器', 'reauthRequired must never show 无法连接服务器');

    h.win.MeshHarborI18n.setLang('en', { syncNative: false });
    await flush();
    assert.equal(h.byId.get('conn-label').textContent, 'Sign in again', 'reauthRequired must live-translate back to EN');

    // Fallback path: cmd_account_state unavailable (state.accountState === null), status has attention_reason: 'revoked'.
    const fallbackStatus = makeStatus({
      enrolled: true,
      personal_enrolled: true,
      has_invitations: false,
      attention: '/etc/meshharbor/re-enroll.required',
      attention_reason: 'revoked',
    });
    const hFallback = createHarness(async (cmd) => {
      switch (cmd) {
        case 'cmd_launch_intent': return null;
        case 'cmd_account_state': return null;
        case 'cmd_status': return fallbackStatus;
        case 'cmd_device_view': return disconnectedDv;
        case 'cmd_invitations': return { own_account: false, grants: [] };
        default: return null;
      }
    }, '#/overview');
    hFallback.fireDomReady();
    await flush();

    assert.equal(hFallback.win.MeshHarbor.isPersonalSignedIn(), false, 'Fallback status with reauth attention_reason must not report personally signed in');
    assert.equal(hFallback.byId.get('conn-dot').className, 'dot dot-warn');
    assert.equal(hFallback.byId.get('conn-label').textContent, 'Sign in again', 'Fallback reauth status must show Sign in again, never Server unreachable');
    hFallback.win.MeshHarborI18n.setLang('zh-CN', { syncNative: false });
    await flush();
    assert.equal(hFallback.byId.get('conn-label').textContent, '需要重新登录');
    hFallback.win.MeshHarborI18n.setLang('en', { syncNative: false });
    await flush();
  }

  // 11. Friendly bilingual elevation-cancelled error mapping for cmd_join and cmd_invite_features with live meshharbor:lang switching.
  {
    const grants = [
      ['temp-aid-1', {
        invite_id: 'cccccccccccccccccccccccc',
        inviter: 'Grace',
        org: 'Lab Q',
        access_until_ms: Date.now() + 7200_000,
        features: { desktop_view: true, files: true },
        features_revision: 1,
      }],
    ];
    const snap = makeSnapshot({
      revision: 1,
      auth_epoch: 1,
      signed_in: false,
      has_invitations: true,
      invitations_count: 1,
      status: makeStatus({ enrolled: true, personal_enrolled: false, has_invitations: true }),
    });
    const h = createHarness(async (cmd) => {
      switch (cmd) {
        case 'cmd_launch_intent': return null;
        case 'cmd_account_state': return snap;
        case 'cmd_status': return snap.status;
        case 'cmd_device_view':
          return {
            available: true,
            status: {
              node_id: 'temp-aid-1',
              connected: true,
              personal_enrolled: false,
              orgs: [{ label: 'primary', agent_id: 'temp-aid-1', primary: true, enabled: true, connected: true, temporary: true }],
            },
            peers: [],
          };
        case 'cmd_invitations': return { own_account: false, grants };
        case 'cmd_join_preview':
          return {
            inviter: 'Hank',
            org: 'Lab R',
            server: 'https://mesh.example',
            access_until_ms: Date.now() + 7200_000,
            features_supported: true,
            allow_role_count: 0,
          };
        case 'cmd_join':
          throw 'Administrator approval (UAC) was cancelled; personal device promotion aborted.';
        case 'cmd_invite_features':
          throw 'osascript: execution error: User canceled. (-128)';
        default: return null;
      }
    }, '#/onboarding');
    h.fireDomReady();
    await flush();

    function findButtons(node, out = []) {
      if (!node || typeof node !== 'object') return out;
      if (node.tagName === 'BUTTON') out.push(node);
      for (const ch of node.children || []) findButtons(ch, out);
      return out;
    }

    const expectedEn =
      'Administrator approval was cancelled. Approve the system prompt to grant access on this device.';
    const expectedZh =
      '已取消管理员授权。如需在本机授予访问权限，请同意系统弹出的管理员确认框。';

    // A) cmd_join elevation cancelled -> localized EN/zh-CN message in #join-feedback, live re-translation on meshharbor:lang!
    h.byId.get('join-code').value = '1234-5678';
    h.byId.get('btn-join').click();
    await flush();
    const acceptBtn = findButtons(h.byId.get('join-pending')).find((b) => b.className === 'primary');
    assert.ok(acceptBtn, 'join preview must render Accept button');
    acceptBtn.click();
    await flush();

    assert.equal(h.byId.get('join-feedback').hidden, false, 'elevation-cancelled join must surface #join-feedback');
    assert.equal(h.byId.get('join-feedback').textContent, expectedEn);

    h.win.MeshHarborI18n.setLang('zh-CN', { syncNative: false });
    await flush();
    assert.equal(h.byId.get('join-feedback').textContent, expectedZh, 'join elevation-cancelled message must live-translate to zh-CN');

    h.win.MeshHarborI18n.setLang('en', { syncNative: false });
    await flush();
    assert.equal(h.byId.get('join-feedback').textContent, expectedEn, 'join elevation-cancelled message must live-translate back to EN');

    // B) cmd_invite_features elevation cancelled -> localized EN/zh-CN message on held card result, live re-translation on meshharbor:lang!
    const card = h.byId.get('held-invitations').children[0];
    const saveBtn = findButtons(card).find((b) => b.textContent.includes('Save features'));
    assert.ok(saveBtn, 'held invitation card must render Save features button');
    saveBtn.click();
    await flush();
    assert.ok(collectText(h.byId.get('held-invitations')).includes(expectedEn), 'cmd_invite_features elevation-cancelled must render EN message');

    h.win.MeshHarborI18n.setLang('zh-CN', { syncNative: false });
    await flush();
    assert.ok(collectText(h.byId.get('held-invitations')).includes(expectedZh), 'cmd_invite_features elevation-cancelled must live-translate to zh-CN');

    h.win.MeshHarborI18n.setLang('en', { syncNative: false });
    await flush();
    assert.ok(collectText(h.byId.get('held-invitations')).includes(expectedEn), 'cmd_invite_features elevation-cancelled must live-translate back to EN');
  }

  // 12. Deferred feature-ACK daemon event push auto-clears revocation_pending card ("Cleanup pending" -> "Online") & reload banner with zero manual click, and uses accurate cross-platform copy.
  {
    let grants = [
      ['temp-aid-mac', {
        invite_id: 'efefefefefefefefefefefef',
        inviter: 'Bob',
        org: 'MacLab',
        access_until_ms: Date.now() + 7200_000,
        features: { desktop_view: true, ssh: true },
        features_revision: 4,
        revocation_pending: false,
      }],
    ];
    let currentSnap = makeSnapshot({
      revision: 1, identity_epoch: 1, auth_epoch: 1, signed_in: false,
      invitations_count: 1, reload_pending: false,
      status: makeStatus({ enrolled: true, personal_enrolled: false, has_invitations: true }),
    });
    const h = createHarness(async (cmd) => {
      switch (cmd) {
        case 'cmd_launch_intent': return null;
        case 'cmd_account_state': return currentSnap;
        case 'cmd_status': return currentSnap.status;
        case 'cmd_device_view':
          return {
            available: true,
            status: {
              node_id: 'temp-aid-mac',
              connected: true,
              personal_enrolled: false,
              orgs: [{ label: 'primary', agent_id: 'temp-aid-mac', primary: true, enabled: true, connected: true, temporary: true }],
            },
            peers: [],
          };
        case 'cmd_invitations': return { own_account: false, grants };
        case 'cmd_invite_features':
          grants = [
            ['temp-aid-mac', {
              invite_id: 'efefefefefefefefefefefef',
              inviter: 'Bob',
              org: 'MacLab',
              access_until_ms: Date.now() + 7200_000,
              features: { desktop_view: true },
              features_revision: 5,
              revocation_pending: true,
            }],
          ];
          return {
            invite_id: 'efefefefefefefefefefefef',
            features: 'desktop_view',
            features_revision: 5,
            revocation_pending: true,
            enrollment_removed: false,
            cleanup_pending: false,
            restart_triggered: true,
            reload_pending: true,
            reload_error: 'The invitation change was saved locally, but the device service has not finished reloading yet.',
            message: 'reloading',
          };
        default: return null;
      }
    }, '#/onboarding');
    h.fireDomReady();
    await flush();

    function findButtons(node, out = []) {
      if (!node || typeof node !== 'object') return out;
      if (node.tagName === 'BUTTON') out.push(node);
      for (const ch of node.children || []) findButtons(ch, out);
      return out;
    }

    const card0 = h.byId.get('held-invitations').children[0];
    const saveBtn = findButtons(card0).find((b) => b.textContent.includes('Save features'));
    assert.ok(saveBtn);
    saveBtn.click();
    await flush();

    // While deferred ACK is still pending: badge says "Cleanup pending", reload banner is visible,
    // and revocationPending copy does NOT claim Windows-only separate OS services!
    const cardPending = h.byId.get('held-invitations').children[0];
    assert.equal(cardPending.children[0].children[1].textContent, 'Cleanup pending');
    assert.equal(h.byId.get('held-invitations-warn').hidden, false);
    const pendingTextEn = collectText(cardPending);
    assert.ok(pendingTextEn.includes('waiting for the background service to finish reloading'), 'EN revocationPending should explain reload/cleanup honestly');
    assert.ok(!pendingTextEn.includes('separate OS services'), 'EN revocationPending must not falsely claim separate OS services');

    h.win.MeshHarborI18n.setLang('zh-CN', { syncNative: false });
    await flush();
    const pendingTextZh = collectText(h.byId.get('held-invitations').children[0]);
    assert.ok(pendingTextZh.includes('正在等待后台服务完成重载并确认会话清理'), 'zh-CN revocationPending should explain reload/cleanup honestly');
    assert.ok(!pendingTextZh.includes('独立系统服务'), 'zh-CN revocationPending must not falsely claim 独立系统服务');

    h.win.MeshHarborI18n.setLang('en', { syncNative: false });
    await flush();

    // An empty or fallback invitation snapshot (missing expected non-removal grant)
    // MUST NOT prematurely clear the reload-pending warning banner!
    grants = [];
    h.emitTauriEvent('meshharbor:daemon-events', {
      status: true,
      vpn: false,
      sessions: false,
      config: true,
      update: false,
      reconnected: false,
    });
    await flush();
    assert.equal(
      h.byId.get('held-invitations-warn').hidden,
      false,
      'empty/fallback snapshot missing non-removal grant must NOT clear reload-pending warning',
    );

    // Replacement daemon finishes PendingFeatureAck, updates temporary.json (revocation_pending = false),
    // and pushes config/status event over LocalAPI SubscribeEvents!
    grants = [
      ['temp-aid-mac', {
        invite_id: 'efefefefefefefefefefefef',
        inviter: 'Bob',
        org: 'MacLab',
        access_until_ms: Date.now() + 7200_000,
        features: { desktop_view: true },
        features_revision: 5,
        revocation_pending: false,
      }],
    ];
    h.emitTauriEvent('meshharbor:daemon-events', {
      status: true,
      vpn: false,
      sessions: false,
      config: true,
      update: false,
      reconnected: false,
    });
    await flush();

    // Zero manual click: badge transitions to "Online", revocationPending banner disappears,
    // and held-invitations-warn auto-clears!
    const cardDone = h.byId.get('held-invitations').children[0];
    assert.equal(cardDone.children[0].children[1].textContent, 'Online', 'daemon config/status push must auto-transition card from Cleanup pending to Online');
    assert.equal(h.byId.get('held-invitations-warn').hidden, true, 'reload-pending warning banner must auto-clear once refreshInvitations sees settled state');
    assert.ok(!collectText(cardDone).includes('waiting for the background service to finish reloading'), 'revocationPending banner must disappear automatically');
  }

  console.log('auth-lifecycle.cjs: all 4 states, 6 transitions, epoch guards, opId binding, expectedServerUrl/expectedGeneration, reload_pending, reauthRequired status, elevation cancellation, standby/invited-only, stale sign-out, browser-open fallback, cleanup_pending, daemon-event auto-clear, and live EN/zh-CN checks passed');
})();
