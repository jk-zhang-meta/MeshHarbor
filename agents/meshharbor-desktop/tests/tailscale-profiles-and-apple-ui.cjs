// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//
// Headless regression suite for Tailscale-style multi-account profiles,
// strict Idle zero-leak guarantees, closed GuiError formatting, appearance
// theme syncing, and ReauthRequired vs rollback_failed UI contracts.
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

function matchesSingleSelector(el, sel) {
  if (!el || !(el instanceof FakeElement)) return false;
  const s = sel.trim();
  if (!s) return false;
  if (s === '[hidden]') return Boolean(el.hidden);
  if (s === '[data-appearance]') return Object.prototype.hasOwnProperty.call(el.dataset, 'appearance');
  if (s.startsWith('[data-appearance="') && s.endsWith('"]')) {
    return el.dataset.appearance === s.slice(18, -2);
  }
  if (s === '[data-close]') return Object.prototype.hasOwnProperty.call(el.dataset, 'close');
  if (s === '[data-cancel]') return Object.prototype.hasOwnProperty.call(el.dataset, 'cancel');
  if (s === '[href]') return Object.prototype.hasOwnProperty.call(el.attrs, 'href');
  if (s === '[tabindex]:not([tabindex="-1"])') {
    const ti = el.getAttribute('tabindex');
    return ti !== null && ti !== '-1';
  }
  if (s === 'button:not(.danger)') return el.tagName === 'BUTTON' && !el.classList.contains('danger');
  if (s.startsWith('#')) return el.id === s.slice(1);
  if (s.startsWith('.')) return el.classList.contains(s.slice(1));
  return el.tagName === s.toUpperCase();
}

function matchesSelectorList(el, selector) {
  return selector
    .split(',')
    .map((p) => p.trim())
    .filter(Boolean)
    .some((part) => matchesSingleSelector(el, part));
}

class FakeElement {
  constructor(tag, id, ownerDoc) {
    this.tagName = String(tag || 'div').toUpperCase();
    this.id = id || '';
    this._ownerDoc = ownerDoc || null;
    this.hidden = false;
    this.disabled = false;
    this.checked = false;
    this.readOnly = false;
    this.open = false;
    this.value = '';
    this.title = '';
    this.type = '';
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
    if (k === 'id') return this.id;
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
      if (n && typeof n === 'object') {
        n.parentNode = this;
        if (!n._ownerDoc) n._ownerDoc = this._ownerDoc;
      }
      this.children.push(n);
    }
  }
  appendChild(node) {
    if (node && typeof node === 'object') {
      node.parentNode = this;
      if (!node._ownerDoc) node._ownerDoc = this._ownerDoc;
    }
    this.children.push(node);
    return node;
  }
  insertBefore(node, ref) {
    if (node && node.parentNode === this) {
      const oldIdx = this.children.indexOf(node);
      if (oldIdx >= 0) this.children.splice(oldIdx, 1);
    }
    if (node && typeof node === 'object') {
      node.parentNode = this;
      if (!node._ownerDoc) node._ownerDoc = this._ownerDoc;
    }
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
  focus() {
    if (this._ownerDoc) this._ownerDoc.activeElement = this;
  }
  addEventListener(name, fn) {
    (this.events[name] = this.events[name] || []).push(fn);
  }
  click() {
    for (const fn of this.events.click || []) {
      fn({ target: this, preventDefault() {}, stopPropagation() {} });
    }
  }
  contains(node) {
    let cur = node;
    while (cur) {
      if (cur === this) return true;
      cur = cur.parentNode || null;
    }
    return false;
  }
  closest(selector) {
    let cur = this;
    while (cur) {
      if (matchesSelectorList(cur, selector)) return cur;
      cur = cur.parentNode || null;
    }
    return null;
  }
  matches(selector) {
    return matchesSelectorList(this, selector);
  }
  querySelector(selector) {
    const all = this.querySelectorAll(selector);
    return all[0] || null;
  }
  querySelectorAll(selector) {
    const out = [];
    const walk = (node) => {
      for (const ch of node.children || []) {
        if (ch instanceof FakeElement) {
          if (matchesSelectorList(ch, selector)) out.push(ch);
          walk(ch);
        }
      }
    };
    walk(this);
    return out;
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
  const invokedCommands = [];
  const navLinks = {};
  const protectedByDefault = new Set(['devices', 'gpu', 'account', 'tunnels', 'recordings']);

  const doc = {
    readyState: 'complete',
    hidden: false,
    visibilityState: 'visible',
    activeElement: null,
    body: null,
    documentElement: null,
    getElementById: (id) => byId.get(id) || null,
    createElement: (tag) => new FakeElement(tag, '', doc),
    createTextNode: (text) => ({ text, data: text }),
    contains: (node) => Boolean(node && (node === doc.body || doc.body.contains(node))),
    querySelector: (sel) => {
      const m = /^#nav a\[data-view="([a-z]+)"\]$/.exec(sel);
      if (m) return navLinks[m[1]] || null;
      return doc.body.querySelector(sel);
    },
    querySelectorAll: (sel) => {
      if (sel === '#nav a[data-view]') return Object.values(navLinks);
      return doc.body.querySelectorAll(sel);
    },
    addEventListener: (name, fn) => {
      (docEvents[name] = docEvents[name] || []).push(fn);
    },
    dispatchEvent: (ev) => {
      for (const fn of docEvents[ev.type] || []) fn(ev);
    },
  };
  doc.body = new FakeElement('body', 'body', doc);
  doc.documentElement = new FakeElement('html', 'html', doc);
  doc.documentElement.clientWidth = 1280;
  doc.documentElement.clientHeight = 800;
  doc.documentElement.lang = 'en';

  for (const v of ['overview', 'devices', 'gpu', 'account', 'tunnels', 'recordings', 'settings', 'onboarding', 'welcome']) {
    const a = new FakeElement('a', '', doc);
    a.dataset.view = v;
    if (protectedByDefault.has(v)) a.hidden = true;
    navLinks[v] = a;
  }

  function ensureId(id, tag = 'div') {
    if (!byId.has(id)) {
      const el = new FakeElement(tag, id, doc);
      byId.set(id, el);
      doc.body.appendChild(el);
    }
    return byId.get(id);
  }

  for (const id of [
    'brand-version', 'conn-indicator', 'conn-dot', 'conn-label',
    'sidebar-account', 'sb-signin-btn', 'sb-invited-badge', 'sb-account-wrap', 'sb-account-btn',
    'sb-account-avatar', 'sb-account-label', 'sb-account-menu', 'sb-account-menu-email',
    'sb-profiles-header', 'sb-profiles-list', 'sb-add-account-btn', 'sb-manage-profiles-btn',
    'sb-switch-btn', 'sb-signout-btn', 'sb-account-progress', 'sb-account-progress-text',
    'sb-approval-manual', 'sb-approval-code', 'sb-approval-url', 'sb-approval-copy-url',
    'sb-approval-copy-code', 'sb-approval-copy-feedback',
    'sb-switch-cancel', 'sb-account-notice', 'sb-account-error',
    'sb-signout-modal', 'sb-signout-title', 'sb-signout-account', 'sb-signout-body', 'sb-signout-error',
    'sb-signout-confirm', 'sb-signout-manage-invites', 'sb-signout-cancel',
    'sb-profiles-modal', 'sb-profiles-modal-title', 'sb-profiles-close-btn',
    'sb-profiles-modal-list', 'sb-profiles-modal-empty',
    'sb-profile-delete-confirm', 'sb-profile-delete-title', 'sb-profile-delete-body',
    'sb-profile-delete-error', 'sb-profile-delete-cancel', 'sb-profile-delete-yes',
    'login-card', 'login-reenroll-note', 'login-device-name-field', 'device-name',
    'btn-login', 'login-pending', 'enroll-result',
    'ob-switch-card', 'ob-switch-chip', 'ob-switch-account-info', 'btn-switch-account',
    'btn-ob-signout', 'ob-switch-pending',
    'join-card', 'join-code', 'join-device-name', 'join-feedback',
    'btn-join', 'join-pending', 'join-progress',
    'held-card', 'held-invitations-warn', 'held-invitations', 'refresh-invitations',
    'ov-idle-hero', 'ov-idle-signin-btn', 'ov-idle-join-btn', 'ov-idle-prefs-btn',
    'ov-idle-saved-profiles', 'ov-idle-saved-list',
    'ov-not-enrolled', 'ov-invited-only', 'ov-guest-title', 'ov-guest-subtitle', 'ov-guest-status-chip',
    'ov-guest-signin-note', 'ov-guest-join-btn', 'ov-guest-signin-btn', 'ov-btn-signin-own',
    'ov-attention', 'ov-reauth-title', 'ov-reauth-org-body', 'ov-reauth-signin-btn',
    'ov-reauth-switch-btn', 'ov-reauth-signout-btn', 'ov-attention-details',
    'ov-attention-msg', 'ov-attention-path', 'ov-attention-reenroll', 'ov-attention-retire',
    'ov-attention-action-msg',
    'ov-device-card', 'ov-enc-card', 'ov-files-card',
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
    'st-appearance-group', 'st-default-server-card', 'st-default-server-input',
    'st-default-server-save', 'st-default-server-status', 'st-profiles-card', 'st-profiles-manage-btn',
    'tn-stale', 'tn-empty', 'tn-table', 'tn-body', 'tn-add', 'tn-form', 'tn-form-title',
    'tn-node', 'tn-custom-node', 'tn-local', 'tn-remote', 'tn-transport', 'tn-id',
    'tn-submit', 'tn-cancel', 'tn-form-error', 'tn-flows-card', 'tn-flows-body',
    'account-devices', 'account-received', 'account-sent', 'account-error',
    'rc-unavailable', 'rc-content', 'rc-list', 'rc-empty',
    'wl-dev-enrolled', 'wl-dev-unenrolled', 'wl-dev-unenrolled-title', 'wl-dev-unenrolled-body',
    'wl-dev-name', 'wl-dev-server', 'wl-dev-offline',
    'wl-btn-next', 'wl-btn-back', 'wl-btn-skip', 'wl-btn-enroll', 'wl-btn-invite', 'wl-btn-net-enable',
    'wl-btn-apply', 'wl-login-toggle', 'wl-btn-files-open',
    'wl-btn-files-change', 'wl-btn-files-default', 'wl-net-user', 'wl-net-state',
    'wl-net-user-title', 'wl-net-user-text', 'wl-pending', 'wl-pending-text',
  ]) {
    ensureId(id);
  }

  // Wire nested profile delete modal structure and appearance buttons.
  const delConfirm = ensureId('sb-profile-delete-confirm');
  delConfirm.hidden = true;
  for (const childId of [
    'sb-profile-delete-title',
    'sb-profile-delete-body',
    'sb-profile-delete-error',
    'sb-profile-delete-cancel',
    'sb-profile-delete-yes',
  ]) {
    delConfirm.appendChild(ensureId(childId, childId.endsWith('cancel') || childId.endsWith('yes') ? 'button' : 'p'));
  }
  ensureId('sb-profile-delete-error').hidden = true;
  ensureId('sb-profile-delete-cancel').dataset.cancel = '1';
  ensureId('sb-profile-delete-yes').className = 'danger';

  const profilesModal = ensureId('sb-profiles-modal');
  profilesModal.hidden = true;
  profilesModal.appendChild(ensureId('sb-profiles-modal-title', 'h3'));
  const closeProfilesBtn = ensureId('sb-profiles-close-btn', 'button');
  closeProfilesBtn.dataset.close = '1';
  profilesModal.appendChild(closeProfilesBtn);
  profilesModal.appendChild(ensureId('sb-profiles-modal-list'));
  profilesModal.appendChild(ensureId('sb-profiles-modal-empty', 'p'));
  profilesModal.appendChild(delConfirm);

  const appearanceGroup = ensureId('st-appearance-group');
  const appearanceBtns = {};
  for (const mode of ['system', 'light', 'dark']) {
    const btn = new FakeElement('button', 'st-appearance-' + mode, doc);
    btn.dataset.appearance = mode;
    appearanceGroup.appendChild(btn);
    appearanceBtns[mode] = btn;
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
  ensureId('ov-attention-reenroll', 'button').hidden = true;
  ensureId('devices-invited-gate').appendChild(new FakeElement('p', '', doc));
  ensureId('tn-node').options = [];

  for (const v of ['overview', 'devices', 'gpu', 'account', 'tunnels', 'recordings', 'settings', 'onboarding', 'welcome']) {
    const sec = ensureId('view-' + v, 'section');
    sec.hidden = true;
  }

  const location = { hash: initialHash || '#/overview' };
  const storage = new Map();
  const win = {
    document: doc,
    location,
    history: { replaceState(_s, _t, url) { location.hash = url; } },
    innerWidth: 1280,
    innerHeight: 800,
    localStorage: {
      getItem: (k) => (storage.has(k) ? storage.get(k) : null),
      setItem: (k, v) => { storage.set(k, String(v)); },
      removeItem: (k) => { storage.delete(k); },
    },
    __TAURI__: {
      core: {
        invoke: async (cmd, payload) => {
          invokedCommands.push({ cmd, payload });
          return invokeHandler(cmd, payload);
        },
      },
      event: {
        listen: async (name, cb) => {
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
    encodeURIComponent,
    decodeURIComponent,
    parseInt,
    isFinite,
    navigator: {
      language: 'en-US',
      languages: ['en-US'],
      clipboard: {
        writeText: async () => {},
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

  win.MeshHarbor.Grid = {
    create: () => ({
      render() {},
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
      render() {},
      rerender() {},
    }),
  };

  load('overview.js');
  load('devices.js');
  load('gpu.js');
  load('onboarding.js');
  load('settings.js');
  load('tunnels.js');
  load('recordings.js');
  load('account.js');
  load('welcome.js');
  load('consent.js');

  function fireDomReady() {
    for (const fn of docEvents.DOMContentLoaded || []) fn();
  }

  function emitTauriEvent(name, payload) {
    for (const cb of tauriEvents[name] || []) cb({ payload });
  }

  return {
    win,
    doc,
    byId,
    navLinks,
    appearanceBtns,
    invokedCommands,
    fireDomReady,
    emitTauriEvent,
  };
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

function makeIdleStatus(overrides) {
  return makeStatus({
    enrolled: false,
    personal_enrolled: false,
    has_invitations: false,
    agent_id: '',
    tenant_id: '',
    server_url: '',
    device_name: '',
    ...overrides,
  });
}

let passed = 0;
const failures = [];
async function testCase(name, fn) {
  try {
    await fn();
    passed += 1;
    console.log(`PASS: ${name}`);
  } catch (err) {
    failures.push({ name, err });
    console.error(`FAIL: ${name}\n  ${err && err.message ? err.message : err}`);
  }
}

async function main() {
  // (a) Strict Idle zero-leak contract
  await testCase('Strict Idle zero-leak contract', async () => {
    const h = createHarness(async (cmd) => {
      if (cmd === 'cmd_account_state') {
        return {
          revision: 1,
          auth_epoch: 1,
          phase: 'ready',
          mode: 'idle',
          signed_in: false,
          account: null,
          saved_profiles: [],
          status: makeIdleStatus(),
        };
      }
      if (cmd === 'cmd_status') return makeIdleStatus();
      if (cmd === 'cmd_device_view') return { available: false };
      if (cmd === 'cmd_ui_appearance_get') return 'system';
      if (cmd === 'cmd_permissions_status') return { available: false };
      return null;
    });

    h.fireDomReady();
    await flush();

    assert.equal(h.doc.body.dataset.appMode, 'idle');
    assert.equal(h.byId.get('ov-idle-hero').hidden, false);
    assert.equal(h.byId.get('ov-device-card').hidden, true);
    assert.equal(h.byId.get('ov-enc-card').hidden, true);
    assert.equal(h.byId.get('ov-files-card').hidden, true);
    assert.equal(h.byId.get('ov-exit-card').hidden, true);

    assert.equal(h.byId.get('conn-label').textContent, 'Not signed in');
    assert.notEqual(h.byId.get('conn-label').textContent, 'Server unreachable');
    h.win.MeshHarborI18n.setLang('zh-CN', { syncNative: false });
    assert.equal(h.byId.get('conn-label').textContent, '未登录');
    h.win.MeshHarborI18n.setLang('en', { syncNative: false });

    for (const v of ['devices', 'gpu', 'tunnels', 'recordings', 'account']) {
      h.win.MeshHarbor.navigate(v);
      await flush();
      assert.equal(h.win.MeshHarbor.currentView(), 'overview', `idle must redirect ${v} -> overview`);
    }

    const forbidden = new Set([
      'cmd_encoder_caps',
      'cmd_files_dir_view',
      'cmd_devices',
      'cmd_gpu_fleet',
      'cmd_tunnels_view',
      'cmd_recordings_view',
      'cmd_get_pending_consents',
    ]);
    const leaked = h.invokedCommands.filter((c) => forbidden.has(c.cmd)).map((c) => c.cmd);
    assert.deepEqual(leaked, [], `idle mode leaked backend commands: ${leaked.join(', ')}`);
  });

  // (b) Idle Sign In resolves non-empty deviceName and passes it to cmd_login_start
  await testCase('Idle Sign In resolves non-empty deviceName', async () => {
    let loginStartPayload = null;
    const h = createHarness(async (cmd, payload) => {
      if (cmd === 'cmd_account_state') {
        return {
          revision: 1,
          auth_epoch: 1,
          phase: 'ready',
          mode: 'idle',
          signed_in: false,
          account: null,
          saved_profiles: [],
          status: makeIdleStatus(),
        };
      }
      if (cmd === 'cmd_status') return makeIdleStatus();
      if (cmd === 'cmd_device_view') return { available: false };
      if (cmd === 'cmd_ui_appearance_get') return 'system';
      if (cmd === 'cmd_default_device_name') return 'studio-macbook';
      if (cmd === 'cmd_login_start') {
        loginStartPayload = payload;
        return { op_id: 7, user_code: 'ABCD-1234', url: 'https://mesh.example/approve', opened: true };
      }
      if (cmd === 'cmd_login_wait') {
        return {
          revision: 2,
          auth_epoch: 2,
          phase: 'ready',
          mode: 'signedIn',
          signed_in: true,
          account: { email: 'alice@example.com', server_url: 'https://mesh.example', agent_id: 'a1', tenant_id: 't1' },
          status: makeStatus({ device_name: 'studio-macbook' }),
        };
      }
      return null;
    });

    h.fireDomReady();
    await flush();

    h.byId.get('ov-idle-signin-btn').click();
    await flush();

    assert.ok(loginStartPayload, 'clicking #ov-idle-signin-btn must invoke cmd_login_start');
    assert.equal(typeof loginStartPayload.deviceName, 'string');
    assert.ok(
      loginStartPayload.deviceName.trim().length > 0,
      `cmd_login_start must receive a non-empty deviceName, got ${JSON.stringify(loginStartPayload)}`,
    );
  });

  // (c) Tailscale Multi-Account Switcher & Manage Profiles
  await testCase('Tailscale Multi-Account Switcher & Manage Profiles', async () => {
    let currentProfiles = [
      {
        profile_id: 'prof-prod',
        label: 'alice@example.com',
        email: 'alice@example.com',
        org_name: 'Acme Prod',
        server_host: 'prod.mesh.example',
        server_url: 'https://prod.mesh.example',
        active: true,
        credential_state: 'active',
        has_saved_credentials: true,
        last_used_at_ms: Date.now() - 10_000,
      },
      {
        profile_id: 'prof-staging',
        label: 'alice@example.com',
        email: 'alice@example.com',
        org_name: 'Acme Staging',
        server_host: 'staging.mesh.example',
        server_url: 'https://staging.mesh.example',
        active: false,
        credential_state: 'active',
        has_saved_credentials: true,
        last_used_at_ms: Date.now() - 60_000,
      },
      {
        profile_id: 'prof-signedout',
        label: 'bob@example.com',
        email: 'bob@example.com',
        org_name: 'Lab Org',
        server_host: 'lab.mesh.example',
        server_url: 'https://lab.mesh.example',
        active: false,
        credential_state: 'signedOut',
        has_saved_credentials: false,
        last_used_at_ms: Date.now() - 3600_000,
      },
    ];
    let failNextDelete = true;
    const switchCalls = [];
    const deleteCalls = [];

    const h = createHarness(async (cmd, payload) => {
      if (cmd === 'cmd_account_state') {
        return {
          revision: 1,
          auth_epoch: 1,
          phase: 'ready',
          mode: 'signedIn',
          signed_in: true,
          active_profile_id: 'prof-prod',
          account: {
            email: 'alice@example.com',
            org_name: 'Acme Prod',
            server_url: 'https://prod.mesh.example',
            agent_id: 'agent-prod',
            tenant_id: 'tenant-prod',
          },
          saved_profiles: currentProfiles,
          status: makeStatus({ server_url: 'https://prod.mesh.example' }),
        };
      }
      if (cmd === 'cmd_status') return makeStatus({ server_url: 'https://prod.mesh.example' });
      if (cmd === 'cmd_device_view') return { available: true, status: { connected: true, orgs: [] } };
      if (cmd === 'cmd_ui_appearance_get') return 'system';
      if (cmd === 'cmd_profile_switch') {
        switchCalls.push(payload);
        if (payload.profileId === 'prof-staging') {
          currentProfiles = currentProfiles.map((p) => ({
            ...p,
            active: p.profile_id === 'prof-staging',
          }));
          return {
            requires_browser_login: false,
            snapshot: {
              revision: 2,
              auth_epoch: 2,
              phase: 'ready',
              mode: 'signedIn',
              signed_in: true,
              active_profile_id: 'prof-staging',
              account: {
                email: 'alice@example.com',
                org_name: 'Acme Staging',
                server_url: 'https://staging.mesh.example',
                agent_id: 'agent-staging',
                tenant_id: 'tenant-staging',
              },
              saved_profiles: currentProfiles,
              status: makeStatus({ server_url: 'https://staging.mesh.example', agent_id: 'agent-staging' }),
            },
          };
        }
        if (payload.profileId === 'prof-signedout') {
          return {
            requires_browser_login: true,
            server_url: 'https://lab.mesh.example',
          };
        }
      }
      if (cmd === 'cmd_profile_delete') {
        deleteCalls.push(payload);
        if (failNextDelete) {
          failNextDelete = false;
          throw new Error('__MH_GUI_ERR__:{"code":"PROFILE_STALE","operation":"profile_delete"}');
        }
        currentProfiles = currentProfiles.filter((p) => p.profile_id !== payload.profileId);
        return {
          revision: 3,
          auth_epoch: 2,
          phase: 'ready',
          mode: 'signedIn',
          signed_in: true,
          active_profile_id: 'prof-staging',
          account: {
            email: 'alice@example.com',
            org_name: 'Acme Staging',
            server_url: 'https://staging.mesh.example',
            agent_id: 'agent-staging',
            tenant_id: 'tenant-staging',
          },
          saved_profiles: currentProfiles,
          status: makeStatus({ server_url: 'https://staging.mesh.example', agent_id: 'agent-staging' }),
        };
      }
      return null;
    });

    h.fireDomReady();
    await flush();

    // Open account switcher menu
    h.byId.get('sb-account-btn').click();
    assert.equal(h.byId.get('sb-account-menu').hidden, false);

    const rows = h.byId.get('sb-profiles-list').children;
    assert.equal(rows.length, 3);
    assert.equal(rows[0].dataset.profileId, 'prof-prod');
    assert.ok(rows[0].classList.contains('is-active'));
    assert.equal(rows[0].getAttribute('aria-current'), 'true');
    assert.equal(rows[1].dataset.profileId, 'prof-staging');
    assert.equal(rows[2].dataset.profileId, 'prof-signedout');

    // Disambiguate same-email profiles across orgs/hosts
    const prodText = collectText(rows[0]);
    const stagingText = collectText(rows[1]);
    assert.ok(prodText.includes('Acme Prod') || prodText.includes('prod.mesh.example'));
    assert.ok(stagingText.includes('Acme Staging') || stagingText.includes('staging.mesh.example'));
    assert.notEqual(prodText, stagingText);

    // Clicking inactive active-cred profile invokes cmd_profile_switch
    rows[1].click();
    await flush();
    assert.equal(switchCalls.length, 1);
    assert.equal(switchCalls[0].profileId, 'prof-staging');
    assert.equal(h.byId.get('sb-account-menu').hidden, true);

    // Reopen menu & click signedOut profile -> navigates to onboarding with focus=login & server
    h.byId.get('sb-account-btn').click();
    const updatedRows = h.byId.get('sb-profiles-list').children;
    const signedOutRow = updatedRows.find((r) => r.dataset.profileId === 'prof-signedout');
    assert.ok(signedOutRow);
    signedOutRow.click();
    await flush();
    assert.equal(h.win.MeshHarbor.currentView(), 'onboarding');
    assert.equal(h.win.MeshHarbor.currentQuery().get('focus'), 'login');
    assert.equal(h.win.MeshHarbor.currentQuery().get('server'), 'https://lab.mesh.example');

    // Receiving 'meshharbor:profile-requires-signin' navigates to onboarding focus=login & target server
    h.win.MeshHarbor.navigate('overview');
    assert.equal(h.win.MeshHarbor.currentView(), 'overview');
    h.emitTauriEvent('meshharbor:profile-requires-signin', {
      profile_id: 'prof-signedout',
      server_url: 'https://lab.mesh.example',
    });
    await flush();
    assert.equal(h.win.MeshHarbor.currentView(), 'onboarding');
    assert.equal(h.win.MeshHarbor.currentQuery().get('focus'), 'login');
    assert.equal(h.win.MeshHarbor.currentQuery().get('server'), 'https://lab.mesh.example');

    // Manage Profiles: Cancel-focused confirmation, error clearing on Cancel/reopen, and delete
    h.byId.get('sb-manage-profiles-btn').click();
    assert.equal(h.byId.get('sb-profiles-modal').hidden, false);

    const modalRows1 = h.byId.get('sb-profiles-modal-list').children;
    const signedOutModalRow = modalRows1.find((r) => r.dataset.profileId === 'prof-signedout');
    const delButtons = signedOutModalRow.querySelectorAll('button').filter((b) => b.classList.contains('danger'));
    assert.equal(delButtons.length, 1);
    delButtons[0].click();

    assert.equal(h.byId.get('sb-profile-delete-confirm').hidden, false);
    assert.equal(h.doc.activeElement, h.byId.get('sb-profile-delete-cancel'), 'Delete confirmation must focus Cancel');

    // Trigger delete error, then Cancel and reopen -> error must be cleared
    h.byId.get('sb-profile-delete-yes').click();
    await flush();
    assert.equal(h.byId.get('sb-profile-delete-error').hidden, false);
    assert.ok(h.byId.get('sb-profile-delete-error').textContent.trim().length > 0);

    h.byId.get('sb-profile-delete-cancel').click();
    assert.equal(h.byId.get('sb-profile-delete-confirm').hidden, true);
    assert.equal(h.byId.get('sb-profile-delete-error').hidden, true, '#sb-profile-delete-error must clear on Cancel');
    assert.equal(h.byId.get('sb-profile-delete-error').textContent, '');

    h.byId.get('sb-profiles-close-btn').click();
    assert.equal(h.byId.get('sb-profiles-modal').hidden, true);
    h.byId.get('sb-manage-profiles-btn').click();
    assert.equal(h.byId.get('sb-profile-delete-error').hidden, true, '#sb-profile-delete-error must stay cleared on reopen');

    // Confirm deletion of inactive profile
    const modalRows2 = h.byId.get('sb-profiles-modal-list').children;
    const targetRow2 = modalRows2.find((r) => r.dataset.profileId === 'prof-signedout');
    targetRow2.querySelectorAll('button').filter((b) => b.classList.contains('danger'))[0].click();
    h.byId.get('sb-profile-delete-yes').click();
    await flush();

    assert.equal(deleteCalls.length, 2);
    assert.equal(deleteCalls[1].profileId, 'prof-signedout');
    assert.equal(
      h.byId.get('sb-profiles-modal-list').children.some((r) => r.dataset.profileId === 'prof-signedout'),
      false,
    );
  });

  // (d) Closed GuiError zero-leak guarantee (EN + zh-CN)
  await testCase('Closed GuiError zero-leak guarantee', async () => {
    const h = createHarness(async (cmd) => {
      if (cmd === 'cmd_account_state') {
        return {
          revision: 1,
          auth_epoch: 1,
          phase: 'ready',
          mode: 'idle',
          signed_in: false,
          account: null,
          saved_profiles: [],
          status: makeIdleStatus(),
        };
      }
      if (cmd === 'cmd_status') return makeIdleStatus();
      if (cmd === 'cmd_device_view') return { available: false };
      if (cmd === 'cmd_ui_appearance_get') return 'system';
      return null;
    });
    h.fireDomReady();
    await flush();

    const leakyRawInputs = [
      'this is the person-at-the-device socket',
      'run sudo mh enroll --server https://internal.corp',
      '[Other] unhandled local transport failure',
      'localapi error: pipe broken while reading /var/run/mh.sock',
      'encoder_cells_deny: nvenc unavailable on headless host',
    ];
    const structuredPayloads = [
      '__MH_GUI_ERR__:{"code":"SERVICE_UNAVAILABLE","operation":"status","retryable":true,"reference_id":"REF-42"}',
      '__MH_GUI_ERR__:{"code":"REAUTH_REQUIRED","operation":"connect"}',
      '__MH_GUI_ERR__:{"code":"PROFILE_NEEDS_SIGNIN","params":{"account":"alice@example.com"}}',
    ];
    const forbiddenSubstrings = [
      'person-at-the-device',
      'sudo',
      '[other]',
      'localapi',
      'encoder_cells_deny',
      'socket',
      'mh enroll',
      '__mh_gui_err__',
    ];

    for (const lang of ['en', 'zh-CN']) {
      h.win.MeshHarborI18n.setLang(lang, { syncNative: false });
      for (const sample of [...leakyRawInputs, ...structuredPayloads]) {
        const formatted = h.win.MeshHarbor.formatGuiError(sample, 'switch');
        assert.equal(typeof formatted, 'string');
        assert.ok(formatted.trim().length > 0, `${lang}: empty formatted error for ${sample}`);
        const low = formatted.toLowerCase();
        for (const bad of forbiddenSubstrings) {
          assert.equal(
            low.includes(bad),
            false,
            `${lang}: leaked '${bad}' in formatted error ${JSON.stringify(formatted)} from ${JSON.stringify(sample)}`,
          );
        }
      }
    }
  });

  // (e) Appearance switching
  await testCase('Appearance switching syncs html+body dataset.theme and persists', async () => {
    const persisted = [];
    const appearanceEvents = [];
    const h = createHarness(async (cmd, payload) => {
      if (cmd === 'cmd_account_state') {
        return {
          revision: 1,
          auth_epoch: 1,
          phase: 'ready',
          mode: 'idle',
          signed_in: false,
          account: null,
          saved_profiles: [],
          status: makeIdleStatus(),
        };
      }
      if (cmd === 'cmd_status') return makeIdleStatus();
      if (cmd === 'cmd_ui_appearance_get') return 'dark';
      if (cmd === 'cmd_ui_appearance_set') {
        persisted.push(payload.mode);
        return payload.mode;
      }
      return null;
    });
    h.doc.addEventListener('meshharbor:appearance', (ev) => appearanceEvents.push(ev.detail));

    h.fireDomReady();
    await flush();

    assert.equal(h.doc.body.dataset.theme, 'dark');
    assert.equal(h.doc.documentElement.dataset.theme, 'dark');

    h.appearanceBtns.light.click();
    await flush();

    assert.deepEqual(persisted, ['light']);
    assert.equal(h.doc.body.dataset.theme, 'light');
    assert.equal(h.doc.documentElement.dataset.theme, 'light');
    assert.equal(h.appearanceBtns.light.getAttribute('aria-pressed'), 'true');
    assert.ok(appearanceEvents.includes('light'));

    h.emitTauriEvent('meshharbor:appearance', 'dark');
    await flush();
    assert.equal(h.doc.body.dataset.theme, 'dark');
    assert.equal(h.doc.documentElement.dataset.theme, 'dark');
    assert.equal(h.appearanceBtns.dark.getAttribute('aria-pressed'), 'true');
  });

  // (f) ReauthRequired vs rollback_failed
  await testCase('ReauthRequired vs rollback_failed', async () => {
    let snapshot = {
      revision: 1,
      auth_epoch: 1,
      phase: 'reauthRequired',
      mode: 'reauthRequired',
      signed_in: false,
      account: {
        email: 'alice@example.com',
        org_name: 'Acme Org',
        server_url: 'https://mesh.example',
        agent_id: 'agent-1',
        tenant_id: 'tenant-1',
      },
      saved_profiles: [
        {
          profile_id: 'prof-1',
          label: 'alice@example.com',
          email: 'alice@example.com',
          org_name: 'Acme Org',
          server_host: 'mesh.example',
          server_url: 'https://mesh.example',
          active: true,
          credential_state: 'reauthRequired',
        },
      ],
      status: makeStatus({
        enrolled: true,
        personal_enrolled: false,
        has_invitations: false,
        attention: 'auth_rejected',
        attention_reason: 'auth_rejected',
        attention_message: 'Device token rejected',
      }),
    };

    const h = createHarness(async (cmd) => {
      if (cmd === 'cmd_account_state') return snapshot;
      if (cmd === 'cmd_status') return snapshot.status;
      if (cmd === 'cmd_device_view') return { available: true, status: { connected: true, orgs: [] } };
      if (cmd === 'cmd_ui_appearance_get') return 'system';
      return null;
    });

    h.fireDomReady();
    await flush();

    assert.equal(h.doc.body.dataset.appMode, 'reauthRequired');
    assert.ok(
      h.byId.get('ov-reauth-org-body').textContent.includes('Acme Org'),
      'reauthRequired must preserve organization display text',
    );
    assert.equal(h.byId.get('ov-reauth-signin-btn').hidden, false);
    assert.equal(h.byId.get('ov-attention-reenroll').hidden, true, 'must keep single primary CTA');

    const connInd = h.byId.get('conn-indicator');
    assert.equal(connInd.getAttribute('role'), 'button');
    assert.equal(connInd.getAttribute('tabindex'), '0');
    assert.ok(connInd.classList.contains('is-interactive'));
    assert.equal(h.byId.get('conn-label').textContent, 'Sign in again');

    h.win.MeshHarbor.navigate('onboarding', 'focus=login');
    await flush();
    assert.equal(h.win.MeshHarbor.currentView(), 'onboarding');
    assert.equal(h.byId.get('view-onboarding').hidden, false);

    // Transition to signedIn with rollback_failed attention_reason
    snapshot = {
      revision: 2,
      auth_epoch: 2,
      phase: 'ready',
      mode: 'signedIn',
      signed_in: true,
      account: {
        email: 'alice@example.com',
        org_name: 'Acme Org',
        server_url: 'https://mesh.example',
        agent_id: 'agent-1',
        tenant_id: 'tenant-1',
      },
      status: makeStatus({
        enrolled: true,
        personal_enrolled: true,
        has_invitations: false,
        attention: 'rollback_failed: previous config could not be restored',
        attention_reason: 'rollback_failed',
        attention_message: 'Previous configuration rollback failed.',
      }),
    };
    h.emitTauriEvent('meshharbor:auth-changed', snapshot);
    await flush();

    assert.equal(h.doc.body.dataset.appMode, 'signedIn');
    assert.equal(h.byId.get('ov-attention').hidden, false);
    assert.equal(h.byId.get('ov-attention-reenroll').hidden, true);
    assert.equal(connInd.getAttribute('role'), null);
  });

  if (failures.length > 0) {
    console.error(`tailscale-profiles-and-apple-ui failed: ${passed}/6 passed, ${failures.length} failed`);
    process.exit(1);
  }
  console.log(`tailscale-profiles-and-apple-ui passed: ${passed}/6 checks`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
