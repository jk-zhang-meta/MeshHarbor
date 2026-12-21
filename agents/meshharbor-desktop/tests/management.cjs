// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//
// Regression suite for v7.18 Desktop Companion Cleanup:
//  1. Zero manual approval / consent popups or cards in Welcome tour, Overview, or Onboarding
//  2. Clean 5-step Welcome tour (device -> network -> files -> login -> done) preserving #view-welcome
//  3. Background auto-enrolled Guest mode (status.is_guest === true, personal_enrolled === false)
//     across app.js, overview.js, onboarding.js, and welcome.js in EN + zh-CN
'use strict';

const assert = require('node:assert/strict');
const test = require('node:test');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const frontDir = path.join(__dirname, '../src/front');
const html = fs.readFileSync(path.join(frontDir, 'index.html'), 'utf8');
const welcomeSrc = fs.readFileSync(path.join(frontDir, 'welcome.js'), 'utf8');
const { MESSAGES } = require(path.join(frontDir, 'i18n.js'));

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
    const next = force === undefined ? !this.set.has(name) : Boolean(force);
    if (next) this.set.add(name);
    else this.set.delete(name);
    this.el._syncClassName();
    return next;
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
  insertBefore(node) {
    this.children.unshift(node);
    return node;
  }
  replaceChildren(...nodes) {
    this.children = [...nodes];
  }
  addEventListener(name, fn) {
    (this.events[name] = this.events[name] || []).push(fn);
  }
  click() {
    for (const fn of this.events.click || []) fn({ target: this, preventDefault() {}, stopPropagation() {} });
  }
  matches() {
    return false;
  }
  focus() {}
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

async function flush(n = 10) {
  for (let i = 0; i < n; i += 1) {
    await new Promise((r) => setImmediate(r));
  }
}

function createHarness(invokeHandler, initialHash = '#/overview') {
  const byId = new Map();
  const docEvents = {};
  const winEvents = {};
  const navLinks = {};
  const wlProgressItems = [];
  const wlStepNodes = [];

  for (const v of ['overview', 'devices', 'gpu', 'vpn', 'account', 'tunnels', 'recordings', 'settings', 'onboarding']) {
    const a = new FakeElement('a');
    a.dataset.view = v;
    navLinks[v] = a;
  }
  for (const stepName of ['device', 'network', 'files', 'login', 'done']) {
    const li = new FakeElement('li');
    li.dataset.step = stepName;
    wlProgressItems.push(li);
    const div = new FakeElement('div');
    div.dataset.step = stepName;
    div.hidden = true;
    wlStepNodes.push(div);
  }

  function ensureId(id, tag = 'div') {
    if (!byId.has(id)) byId.set(id, new FakeElement(tag, id));
    return byId.get(id);
  }

  for (const id of [
    'brand-version', 'conn-indicator', 'conn-dot', 'conn-label',
    'sidebar-account', 'sb-signin-btn', 'sb-invited-badge', 'sb-account-wrap', 'sb-account-btn',
    'sb-account-avatar', 'sb-account-label', 'sb-account-menu', 'sb-account-menu-email',
    'sb-profiles-header', 'sb-profiles-list', 'sb-add-account-btn', 'sb-switch-btn',
    'sb-manage-profiles-btn', 'sb-signout-btn', 'sb-account-progress', 'sb-account-progress-text',
    'sb-approval-manual', 'sb-approval-code', 'sb-approval-url', 'sb-approval-copy-url',
    'sb-approval-copy-code', 'sb-approval-copy-feedback', 'sb-switch-cancel',
    'sb-account-notice', 'sb-account-error',
    'sb-signout-modal', 'sb-signout-title', 'sb-signout-account', 'sb-signout-body',
    'sb-signout-error', 'sb-signout-confirm', 'sb-signout-manage-invites', 'sb-signout-cancel',
    'ov-idle-hero', 'ov-idle-signin-btn', 'ov-idle-join-btn', 'ov-idle-prefs-btn',
    'ov-idle-saved-profiles', 'ov-idle-saved-list',
    'ov-not-enrolled', 'ov-invited-only', 'ov-guest-title', 'ov-guest-subtitle',
    'ov-guest-status-chip', 'ov-guest-signin-note', 'ov-guest-join-btn', 'ov-guest-signin-btn',
    'ov-btn-signin-own', 'ov-attention', 'ov-reauth-title', 'ov-reauth-org-body',
    'ov-reauth-signin-btn', 'ov-reauth-switch-btn', 'ov-reauth-signout-btn', 'ov-attention-details',
    'ov-attention-msg', 'ov-attention-path', 'ov-attention-reenroll', 'ov-attention-retire',
    'ov-attention-action-msg', 'ov-grant-system', 'ov-btn-grant-system', 'ov-grant-system-msg',
    'ov-permissions', 'ov-invites-card', 'ov-invites-list', 'ov-invites-chip', 'ov-btn-manage-invites',
    'ov-device-card', 'ov-enc-card', 'ov-files-card', 'ov-exit-card',
    'ov-enrolled-chip', 'ov-server', 'ov-app-version', 'ov-service', 'ov-name',
    'ov-link', 'ov-daemon-version', 'ov-ip', 'ov-counts-label', 'ov-counts',
    'ov-dns-label', 'ov-dns', 'ov-open-web-actions', 'ov-btn-open-web',
    'ov-btn-onboard', 'ov-files-open', 'ov-files-change', 'ov-files-default',
    'btn-check-update', 'btn-apply-update', 'ov-update-banner-btn', 'action-output',
    'login-card', 'login-reenroll-note', 'login-device-name-field', 'device-name',
    'btn-login', 'login-pending', 'enroll-result',
    'ob-switch-card', 'ob-switch-chip', 'ob-switch-account-info', 'btn-switch-account',
    'btn-ob-signout', 'ob-switch-pending',
    'join-card', 'join-code', 'join-device-name', 'join-feedback',
    'btn-join', 'join-pending', 'join-progress',
    'held-card', 'held-invitations-warn', 'held-invitations', 'refresh-invitations',
    'wl-dev-enrolled', 'wl-dev-unenrolled', 'wl-dev-unenrolled-title', 'wl-dev-unenrolled-body',
    'wl-dev-name', 'wl-dev-server', 'wl-dev-offline',
    'wl-btn-next', 'wl-btn-back', 'wl-btn-skip', 'wl-btn-enroll', 'wl-btn-invite', 'wl-btn-net-enable',
    'wl-btn-apply', 'wl-login-toggle', 'wl-login-note', 'wl-login-label', 'wl-login-result',
    'wl-btn-files-open', 'wl-btn-files-change', 'wl-btn-files-default', 'wl-files-path',
    'wl-files-actions', 'wl-files-note', 'wl-files-result',
    'wl-net-user', 'wl-net-state', 'wl-net-user-title', 'wl-net-user-text', 'wl-net-result',
    'wl-sum-network', 'wl-sum-login', 'wl-pending', 'wl-pending-text', 'wl-pending-result',
  ]) {
    ensureId(id);
  }
  ensureId('sb-signout-modal').hidden = true;
  ensureId('sb-account-menu').hidden = true;
  ensureId('sb-account-wrap').hidden = true;
  ensureId('sb-invited-badge').hidden = true;
  ensureId('ov-invited-only').hidden = true;
  ensureId('ov-invites-card').hidden = true;
  ensureId('ov-attention').hidden = true;
  ensureId('ov-not-enrolled').hidden = true;
  ensureId('wl-dev-unenrolled').className = 'banner banner-warn';

  for (const v of ['overview', 'devices', 'gpu', 'vpn', 'account', 'tunnels', 'recordings', 'settings', 'onboarding', 'welcome']) {
    const sec = ensureId('view-' + v, 'section');
    sec.hidden = true;
  }

  const location = { hash: initialHash };
  const body = new FakeElement('body');
  const docEl = new FakeElement('html');
  const doc = {
    readyState: 'complete',
    hidden: false,
    visibilityState: 'visible',
    activeElement: null,
    body,
    documentElement: docEl,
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
      if (sel === '#wl-progress li') return wlProgressItems;
      if (sel === '#view-welcome .wl-step') return wlStepNodes;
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
  const calls = [];
  const win = {
    document: doc,
    location,
    history: { replaceState(_s, _t, url) { location.hash = url; } },
    localStorage: {
      getItem: (k) => (storage.has(k) ? storage.get(k) : null),
      setItem: (k, v) => { storage.set(k, String(v)); },
      removeItem: (k) => { storage.delete(k); },
    },
    __TAURI__: {
      core: {
        invoke: async (cmd, payload) => {
          calls.push([cmd, payload]);
          return invokeHandler(cmd, payload);
        },
      },
      event: {
        listen: async () => () => {},
      },
    },
    CustomEvent: class CustomEvent {
      constructor(type, init) {
        this.type = type;
        this.detail = init ? init.detail : undefined;
      }
    },
    Event: class Event {
      constructor(type) {
        this.type = type;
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
    URL,
    URLSearchParams,
    encodeURIComponent,
    decodeURIComponent,
    parseInt,
    isFinite,
    navigator: { language: 'en-US', languages: ['en-US'] },
  };
  win.window = win;
  win.globalThis = win;

  const ctx = vm.createContext(win);
  for (const file of ['i18n.js', 'app.js', 'overview.js', 'onboarding.js', 'welcome.js']) {
    vm.runInContext(fs.readFileSync(path.join(frontDir, file), 'utf8'), ctx, { filename: file });
  }

  return {
    win,
    doc,
    byId,
    navLinks,
    wlProgressItems,
    wlStepNodes,
    calls,
    fireDomReady() {
      for (const fn of docEvents.DOMContentLoaded || []) fn();
    },
  };
}

test('manual platform-management and Welcome consent approval UI are removed cleanly', () => {
  // Overview & Onboarding have no manual platform-management approval card or nag copy.
  assert.equal(fs.existsSync(path.join(frontDir, 'management.js')), false, 'management.js must be removed');
  assert.equal(html.includes('id="ov-management"'), false, 'Overview must not include #ov-management');
  assert.equal(html.includes('src="management.js"'), false, 'index.html must not load management.js');
  assert.equal(html.includes('data-i18n="mg.onboarding"'), false, 'Onboarding must not show manual management nag');

  // Welcome tour preserves #view-welcome for vmtest but has no consent approval step.
  assert.ok(html.includes('id="view-welcome"'), '#view-welcome section must remain intact');
  assert.equal(html.includes('data-step="consent"'), false, 'Welcome tour must not contain a consent step');
  assert.equal(html.includes('id="wl-consent-ask"'), false, 'Welcome tour must not contain #wl-consent-ask');
  assert.equal(html.includes('id="wl-sum-consent"'), false, 'Welcome summary must not show consent approval');
  assert.equal(welcomeSrc.includes("'consent'"), false, 'welcome.js STEPS must not include consent');
  assert.equal(welcomeSrc.includes('auto_grant_session'), false, 'welcome.js must not prompt for auto_grant_session');

  for (const lang of ['en', 'zh-CN']) {
    assert.equal(Object.keys(MESSAGES[lang]).some((k) => k.startsWith('mg.')), false, `${lang}: mg.* keys removed`);
    assert.equal(Object.keys(MESSAGES[lang]).some((k) => k.startsWith('wl.consent.')), false, `${lang}: wl.consent.* keys removed`);
    assert.equal(Object.prototype.hasOwnProperty.call(MESSAGES[lang], 'wl.step.consent'), false);
    assert.ok(MESSAGES[lang]['guest.modeChip'], `${lang}: guest.modeChip must exist`);
    assert.ok(MESSAGES[lang]['guest.autoSignInAction'], `${lang}: guest.autoSignInAction must exist`);
    assert.ok(MESSAGES[lang]['guest.autoJoinAction'], `${lang}: guest.autoJoinAction must exist`);
  }
});

test('Welcome tour walks 5 clean steps (device -> network -> files -> login -> done) with Guest mode support', async () => {
  const configWrites = [];
  let firstRunDone = false;
  const h = createHarness(async (cmd, payload) => {
    switch (cmd) {
      case 'cmd_launch_intent': return { view: 'welcome' };
      case 'cmd_desktop_state': return { first_run_done: false, platform: 'linux', macos_privileged_half: false };
      case 'cmd_account_state': return null;
      case 'cmd_status':
        return {
          enrolled: true,
          personal_enrolled: false,
          has_invitations: false,
          is_guest: true,
          device_name: 'fresh-guest-pc',
          server_url: 'https://www.itachi.fans/meshharbor',
          agent_version: '7.18.0',
          service_running: true,
          service_kind: 'scmService',
        };
      case 'cmd_device_view':
        return {
          available: true,
          status: { connected: true, is_guest: true, personal_enrolled: false, name: 'fresh-guest-pc', orgs: [] },
          peers: [],
        };
      case 'cmd_config_entries': return [];
      case 'cmd_config_set':
        configWrites.push(payload);
        return { key: payload.key, value: payload.value, restart_required: false };
      case 'cmd_files_dir_view': return { available: true, supported: true, effective: '/home/user/Downloads', configured: null };
      case 'cmd_autostart_get': return { supported: true, enabled: true, note: '' };
      case 'cmd_first_run_done':
        firstRunDone = true;
        return null;
      default: return null;
    }
  }, '#/welcome');

  h.fireDomReady();
  await flush();

  const activeStep = () => h.wlStepNodes.find((n) => !n.hidden)?.dataset.step;
  assert.equal(h.win.MeshHarbor.currentView(), 'welcome');
  assert.equal(activeStep(), 'device');

  // Step 1 reflects background Guest mode calmly (not a warning banner) with EN/zh-CN parity.
  assert.equal(h.byId.get('wl-dev-enrolled').hidden, true);
  assert.equal(h.byId.get('wl-dev-unenrolled').hidden, false);
  assert.equal(h.byId.get('wl-dev-unenrolled').classList.contains('banner-guest'), true);
  assert.equal(h.byId.get('wl-dev-unenrolled').classList.contains('banner-warn'), false);
  assert.equal(h.byId.get('wl-dev-unenrolled-title').textContent, 'Connected in Guest mode');

  h.win.MeshHarborI18n.setLang('zh-CN', { syncNative: false });
  await flush();
  assert.equal(h.byId.get('wl-dev-unenrolled-title').textContent, '访客模式已就绪');
  h.win.MeshHarborI18n.setLang('en', { syncNative: false });
  await flush();

  // Walk Next through all 5 steps: device -> network -> files -> login -> done -> overview.
  const visited = [activeStep()];
  for (let i = 0; i < 4; i += 1) {
    h.byId.get('wl-btn-next').click();
    await flush();
    visited.push(activeStep());
  }
  assert.deepEqual(visited, ['device', 'network', 'files', 'login', 'done']);
  assert.equal(configWrites.length, 0, 'Welcome tour must never write consent config automatically');

  h.byId.get('wl-btn-next').click();
  await flush();
  assert.equal(firstRunDone, true);
  assert.equal(h.win.MeshHarbor.currentView(), 'overview');
});

test('Background auto-enrolled Guest mode renders clean Apple-native Guest UI without errors or traps', async () => {
  const h = createHarness(async (cmd) => {
    switch (cmd) {
      case 'cmd_launch_intent': return null;
      case 'cmd_account_state': return null;
      case 'cmd_status':
        return {
          enrolled: true,
          personal_enrolled: false,
          has_invitations: false,
          is_guest: true,
          agent_id: '660000000000000000000001',
          tenant_id: '660000000000000000000002',
          server_url: 'https://www.itachi.fans/meshharbor',
          device_name: 'new-office-pc',
          agent_version: '7.18.0',
          service_running: true,
          service_kind: 'scmService',
        };
      case 'cmd_device_view':
        return {
          available: true,
          status: {
            node_id: '660000000000000000000001',
            name: 'new-office-pc',
            version: '7.18.0',
            connected: true,
            is_guest: true,
            personal_enrolled: false,
            orgs: [],
          },
          peers: [],
        };
      case 'cmd_invitations': return { own_account: false, grants: [] };
      case 'cmd_rc_sessions': return [];
      case 'cmd_update_status': return { stage: 'idle', current: '7.18.0' };
      default: return null;
    }
  }, '#/overview');

  h.fireDomReady();
  await flush();

  assert.equal(h.win.MeshHarbor.appMode(), 'guest');
  assert.equal(h.doc.body.dataset.appMode, 'guest');
  assert.equal(h.win.MeshHarbor.isPersonalSignedIn(), false);
  assert.equal(h.win.MeshHarbor.isGuestMode(), true);
  assert.equal(h.win.MeshHarbor.isAutoGuestMode(), true);

  // Overview Guest card shows crisp Guest status chip + Sign in & Accept invite buttons, no error banner.
  assert.equal(h.byId.get('ov-invited-only').hidden, false);
  assert.equal(h.byId.get('ov-attention').hidden, true);
  assert.equal(h.byId.get('ov-not-enrolled').hidden, true);
  assert.equal(h.byId.get('ov-device-card').hidden, true);
  assert.equal(h.byId.get('ov-invites-card').hidden, true, 'auto-guest with 0 invitations hides empty invites card');
  assert.equal(h.byId.get('ov-guest-title').textContent, 'Guest Mode');
  assert.equal(h.byId.get('ov-guest-status-chip').textContent, 'Guest');
  assert.equal(h.byId.get('ov-guest-signin-note').hidden, true);
  assert.equal(h.byId.get('ov-guest-signin-btn').textContent, 'Sign in');
  assert.equal(h.byId.get('ov-guest-signin-btn').className, 'primary');
  assert.equal(h.byId.get('ov-guest-join-btn').textContent, 'Accept invite');

  // Sidebar displays clean Guest chip/dot and Sign in button.
  assert.equal(h.byId.get('sb-signin-btn').hidden, false);
  assert.equal(h.byId.get('sb-invited-badge').hidden, false);
  assert.equal(h.byId.get('sb-invited-badge').textContent, 'Guest');
  assert.equal(h.byId.get('conn-dot').className, 'dot dot-guest');
  assert.equal(h.byId.get('conn-label').textContent, 'Guest');

  // Protected views redirect cleanly back to overview.
  for (const v of ['devices', 'gpu', 'vpn', 'account', 'tunnels', 'recordings']) {
    h.win.MeshHarbor.navigate(v);
    await flush();
    assert.equal(h.win.MeshHarbor.currentView(), 'overview', `guest mode must redirect ${v} -> overview`);
  }

  // Live EN -> zh-CN switching translates all Guest mode labels.
  h.win.MeshHarborI18n.setLang('zh-CN', { syncNative: false });
  await flush();
  assert.equal(h.byId.get('ov-guest-title').textContent, '访客模式');
  assert.equal(h.byId.get('ov-guest-status-chip').textContent, '访客模式');
  assert.equal(h.byId.get('ov-guest-signin-btn').textContent, '登录账号');
  assert.equal(h.byId.get('ov-guest-join-btn').textContent, '接受邀请');
  assert.equal(h.byId.get('sb-invited-badge').textContent, '访客模式');
  assert.equal(h.byId.get('conn-label').textContent, '访客模式');

  // One-click Sign in & Accept invite entrypoints route directly to Onboarding login / join.
  h.byId.get('ov-guest-signin-btn').click();
  await flush();
  assert.equal(h.win.MeshHarbor.currentView(), 'onboarding');
  assert.equal(h.win.MeshHarbor.currentQuery().get('focus'), 'login');
  assert.equal(h.byId.get('login-card').hidden, false);
  assert.equal(h.byId.get('ob-switch-card').hidden, true);

  h.win.MeshHarbor.navigate('overview');
  await flush();
  h.byId.get('ov-guest-join-btn').click();
  await flush();
  assert.equal(h.win.MeshHarbor.currentView(), 'onboarding');
  assert.equal(h.win.MeshHarbor.currentQuery().get('focus'), 'join');
  assert.equal(h.byId.get('join-card').hidden, false);
});

test('Guest mode stays safe when auth snapshot says idle or personal_enrolled is omitted', async () => {
  const h = createHarness(async (cmd) => {
    if (cmd === 'cmd_account_state') {
      return {
        revision: 1,
        auth_epoch: 1,
        phase: 'ready',
        mode: 'idle',
        signed_in: false,
        invitations_count: 0,
        status: {
          enrolled: true,
          is_guest: true,
          has_invitations: false,
          service_running: true,
        },
      };
    }
    if (cmd === 'cmd_device_view') {
      return {
        available: true,
        status: { connected: true, is_guest: true, orgs: [] },
        peers: [],
      };
    }
    if (cmd === 'cmd_invitations') return { own_account: false, grants: [] };
    if (cmd === 'cmd_rc_sessions') return [];
    return null;
  }, '#/overview');

  h.fireDomReady();
  await flush();

  assert.equal(h.win.MeshHarbor.isPersonalSignedIn(), false);
  assert.equal(h.win.MeshHarbor.appMode(), 'guest');
  assert.equal(h.byId.get('ov-invited-only').hidden, false);
  assert.equal(h.byId.get('ov-guest-status-chip').textContent, 'Guest');
});

test('Guest mode copy never falsely claims Connected while connecting or offline (Overview + Welcome, EN + zh-CN)', async () => {
  for (const scenario of [
    {
      name: 'connecting',
      dv: { available: true, status: { connected: false, is_guest: true, personal_enrolled: false, orgs: [] }, peers: [] },
      expectChipEn: 'Guest · Connecting…',
      expectChipZh: '访客模式 · 连接中…',
      expectWlTitleEn: 'Guest mode (connecting…)',
      expectWlTitleZh: '访客模式（连接中…）',
    },
    {
      name: 'offline',
      dv: { available: false, reason: 'daemon_unreachable', status: null, peers: [] },
      expectChipEn: 'Service offline',
      expectChipZh: '服务未运行',
      expectWlTitleEn: 'Guest mode (service offline)',
      expectWlTitleZh: '访客模式（服务未运行）',
    },
  ]) {
    const h = createHarness(async (cmd) => {
      switch (cmd) {
        case 'cmd_launch_intent': return null;
        case 'cmd_account_state': return null;
        case 'cmd_desktop_state': return { first_run_done: false, platform: 'linux', macos_privileged_half: false };
        case 'cmd_status':
          return {
            enrolled: true,
            personal_enrolled: false,
            has_invitations: false,
            is_guest: true,
            device_name: 'offline-guest-pc',
            agent_version: '7.18.0',
            service_running: scenario.name === 'connecting',
            service_kind: 'scmService',
          };
        case 'cmd_device_view': return scenario.dv;
        case 'cmd_invitations': return { own_account: false, grants: [] };
        case 'cmd_rc_sessions': return [];
        case 'cmd_config_entries': return [];
        default: return null;
      }
    }, '#/overview');

    h.fireDomReady();
    await flush();

    // Overview: chip + subtitle are connection-accurate and NEVER claim "connected".
    assert.equal(h.byId.get('ov-guest-status-chip').textContent, scenario.expectChipEn, `${scenario.name}: EN chip`);
    assert.equal(
      /\bconnected\b/i.test(h.byId.get('ov-guest-subtitle').textContent),
      false,
      `${scenario.name}: EN overview subtitle must not claim connected (got: ${h.byId.get('ov-guest-subtitle').textContent})`,
    );

    h.win.MeshHarborI18n.setLang('zh-CN', { syncNative: false });
    await flush();
    assert.equal(h.byId.get('ov-guest-status-chip').textContent, scenario.expectChipZh, `${scenario.name}: zh-CN chip`);
    assert.equal(
      h.byId.get('ov-guest-subtitle').textContent.includes('以访客模式运行'),
      false,
      `${scenario.name}: zh-CN overview subtitle must not claim running/connected`,
    );

    // Welcome Step 1: title + body are connection-accurate and NEVER claim "Connected" / "已就绪".
    h.win.MeshHarborI18n.setLang('en', { syncNative: false });
    h.win.MeshHarbor.navigate('welcome');
    await flush();
    assert.equal(h.byId.get('wl-dev-unenrolled-title').textContent, scenario.expectWlTitleEn, `${scenario.name}: EN welcome title`);
    assert.equal(
      /\bconnected\b/i.test(h.byId.get('wl-dev-unenrolled-title').textContent),
      false,
      `${scenario.name}: EN welcome title must not claim connected`,
    );
    assert.equal(
      /\bconnected\b/i.test(h.byId.get('wl-dev-unenrolled-body').textContent),
      false,
      `${scenario.name}: EN welcome body must not claim connected`,
    );

    h.win.MeshHarborI18n.setLang('zh-CN', { syncNative: false });
    await flush();
    assert.equal(h.byId.get('wl-dev-unenrolled-title').textContent, scenario.expectWlTitleZh, `${scenario.name}: zh-CN welcome title`);
    assert.equal(
      h.byId.get('wl-dev-unenrolled-title').textContent.includes('已就绪'),
      false,
      `${scenario.name}: zh-CN welcome title must not claim 已就绪 while ${scenario.name}`,
    );
  }
});

test('Guest retirement to standby clears stale cached deviceView immediately across Welcome and Overview', async () => {
  // Path A: cmd_status poll transitions Guest -> standby while deviceView was cached as connected Guest.
  let currentStatus = {
    enrolled: true,
    personal_enrolled: false,
    has_invitations: false,
    is_guest: true,
    device_name: 'retiring-guest-pc',
    agent_version: '7.18.0',
    service_running: true,
    service_kind: 'scmService',
  };
  let dvCalls = 0;
  const hStatus = createHarness(async (cmd) => {
    switch (cmd) {
      case 'cmd_launch_intent': return null;
      case 'cmd_account_state': return null;
      case 'cmd_desktop_state': return { first_run_done: false, platform: 'linux', macos_privileged_half: false };
      case 'cmd_status': return currentStatus;
      case 'cmd_device_view':
        dvCalls += 1;
        return {
          available: true,
          status: { connected: true, is_guest: true, personal_enrolled: false, name: 'retiring-guest-pc', orgs: [] },
          peers: [],
        };
      case 'cmd_invitations': return { own_account: false, grants: [] };
      case 'cmd_rc_sessions': return [];
      case 'cmd_config_entries': return [];
      default: return null;
    }
  }, '#/welcome');

  hStatus.fireDomReady();
  await flush();

  // Initially cached as connected Guest.
  assert.equal(hStatus.win.MeshHarbor.appMode(), 'guest');
  assert.equal(hStatus.win.MeshHarbor.isGuestMode(), true);
  assert.ok(hStatus.win.MeshHarbor.get('deviceView')?.status?.is_guest === true);
  assert.equal(hStatus.byId.get('wl-dev-unenrolled-title').textContent, 'Connected in Guest mode');
  const dvCallsBeforeRetirement = dvCalls;

  // Guest retires to standby without any new deviceView response!
  currentStatus = {
    enrolled: false,
    personal_enrolled: false,
    has_invitations: false,
    is_guest: false,
    device_name: '',
    agent_version: '7.18.0',
    service_running: true,
    service_kind: 'scmService',
  };
  await hStatus.win.MeshHarbor.refreshStatus();
  await flush();

  assert.equal(dvCalls, dvCallsBeforeRetirement, 'standby must not trigger another deviceView poll');
  assert.equal(hStatus.win.MeshHarbor.get('deviceView'), null, 'stale Guest deviceView must be cleared on retirement');
  assert.equal(hStatus.win.MeshHarbor.isGuestMode(), false);
  assert.equal(hStatus.win.MeshHarbor.appMode(), 'idle');
  assert.equal(hStatus.byId.get('wl-dev-unenrolled-title').textContent, 'Not signed in yet');
  assert.equal(hStatus.byId.get('wl-dev-unenrolled').classList.contains('banner-guest'), false);
  assert.equal(hStatus.byId.get('wl-dev-unenrolled').classList.contains('banner-warn'), true);
  assert.equal(hStatus.byId.get('ov-idle-hero').hidden, false);
  assert.equal(hStatus.byId.get('ov-invited-only').hidden, true);
  assert.equal(hStatus.byId.get('conn-label').textContent, 'Not signed in');
  assert.equal(hStatus.byId.get('sb-invited-badge').hidden, true);

  hStatus.win.MeshHarborI18n.setLang('zh-CN', { syncNative: false });
  await flush();
  assert.equal(hStatus.byId.get('wl-dev-unenrolled-title').textContent, '尚未登录');

  // Path B: authoritative auth snapshot transitions Guest -> idle while stale Guest deviceView is cached.
  const hAuth = createHarness(async (cmd) => {
    switch (cmd) {
      case 'cmd_launch_intent': return null;
      case 'cmd_account_state':
        return {
          revision: 1,
          auth_epoch: 1,
          phase: 'ready',
          mode: 'guest',
          signed_in: false,
          invitations_count: 0,
          status: {
            enrolled: true,
            personal_enrolled: false,
            has_invitations: false,
            is_guest: true,
            service_running: true,
          },
        };
      case 'cmd_device_view':
        return {
          available: true,
          status: { connected: true, is_guest: true, personal_enrolled: false, orgs: [] },
          peers: [],
        };
      case 'cmd_invitations': return { own_account: false, grants: [] };
      case 'cmd_rc_sessions': return [];
      case 'cmd_config_entries': return [];
      case 'cmd_desktop_state': return { first_run_done: false, platform: 'linux', macos_privileged_half: false };
      default: return null;
    }
  }, '#/welcome');

  hAuth.fireDomReady();
  await flush();
  assert.equal(hAuth.win.MeshHarbor.appMode(), 'guest');
  assert.equal(hAuth.byId.get('wl-dev-unenrolled-title').textContent, 'Connected in Guest mode');
  assert.ok(hAuth.win.MeshHarbor.get('deviceView')?.status?.is_guest === true);

  // Push standby auth snapshot (without embedded deviceView) -> must leave Guest immediately!
  hAuth.win.MeshHarbor.applyAuthSnapshot({
    revision: 2,
    auth_epoch: 1,
    phase: 'ready',
    mode: 'idle',
    signed_in: false,
    invitations_count: 0,
    status: {
      enrolled: false,
      personal_enrolled: false,
      has_invitations: false,
      is_guest: false,
      service_running: true,
    },
  });
  await flush();

  assert.equal(hAuth.win.MeshHarbor.get('deviceView'), null, 'auth snapshot leaving Guest must clear cached deviceView');
  assert.equal(hAuth.win.MeshHarbor.isGuestMode(), false);
  assert.equal(hAuth.win.MeshHarbor.appMode(), 'idle');
  assert.equal(hAuth.byId.get('wl-dev-unenrolled-title').textContent, 'Not signed in yet');
  assert.equal(hAuth.byId.get('ov-idle-hero').hidden, false);
  assert.equal(hAuth.byId.get('ov-invited-only').hidden, true);
  assert.equal(hAuth.byId.get('conn-label').textContent, 'Not signed in');
});
