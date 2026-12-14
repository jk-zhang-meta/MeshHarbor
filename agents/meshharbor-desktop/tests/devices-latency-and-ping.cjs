// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//
// Headless unit test for Devices view Connection RTT auto-refresh, manual
// Refresh re-probing (including newly returned rows), and Ping column
// auto-expiring results (including repeat-click timer reset and error expiry).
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
    this.el._syncClass();
  }
  remove(...names) {
    for (const n of names) this.set.delete(n);
    this.el._syncClass();
  }
  toggle(name, force) {
    const on = force === undefined ? !this.set.has(name) : Boolean(force);
    if (on) this.set.add(name);
    else this.set.delete(name);
    this.el._syncClass();
    return on;
  }
  contains(name) {
    return this.set.has(name);
  }
}

class FakeText {
  constructor(data) {
    this.nodeType = 3;
    this.data = String(data == null ? '' : data);
    this.parentNode = null;
  }
  get textContent() {
    return this.data;
  }
  set textContent(v) {
    this.data = String(v == null ? '' : v);
  }
}

class FakeElement {
  constructor(tag, id) {
    this.nodeType = 1;
    this.tagName = String(tag || 'div').toUpperCase();
    this.id = id || '';
    this.hidden = false;
    this.disabled = false;
    this.value = '';
    this.title = '';
    this.type = '';
    this._text = '';
    this._class = '';
    this.classList = new FakeClassList(this);
    this.dataset = {};
    this.attrs = {};
    this.style = {};
    this.children = [];
    this.events = {};
    this.parentNode = null;
  }
  _syncClass() {
    this._class = [...this.classList.set].join(' ');
  }
  get className() {
    return this._class;
  }
  set className(v) {
    this._class = String(v || '');
    this.classList.set = new Set(this._class.split(/\s+/).filter(Boolean));
  }
  get textContent() {
    if (this.children.length) return this.children.map((c) => c.textContent || '').join('');
    return this._text;
  }
  set textContent(v) {
    this._text = String(v == null ? '' : v);
    this.children = [];
  }
  get childNodes() {
    return this.children;
  }
  get firstChild() {
    return this.children[0] || null;
  }
  getAttribute(k) {
    if (k === 'class') return this._class;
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
    for (const n of nodes) this.appendChild(n);
  }
  appendChild(node) {
    if (node && typeof node === 'object') {
      if (node.parentNode) node.remove && node.remove();
      node.parentNode = this;
    }
    this.children.push(node);
    return node;
  }
  insertBefore(node, ref) {
    if (node && typeof node === 'object') {
      if (node.parentNode) node.remove && node.remove();
      node.parentNode = this;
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
  replaceChildren(...nodes) {
    for (const c of this.children) if (c && typeof c === 'object') c.parentNode = null;
    this.children = [];
    this._text = '';
    this.append(...nodes);
  }
  remove() {
    if (!this.parentNode) return;
    const i = this.parentNode.children.indexOf(this);
    if (i >= 0) this.parentNode.children.splice(i, 1);
    this.parentNode = null;
  }
  addEventListener(type, fn) {
    (this.events[type] ||= []).push(fn);
  }
  dispatch(type, ev) {
    for (const fn of this.events[type] || []) fn(ev || { target: this, stopPropagation() {}, preventDefault() {} });
  }
  click() {
    if (this.disabled) return;
    this.dispatch('click');
  }
  querySelector(sel) {
    return this.querySelectorAll(sel)[0] || null;
  }
  querySelectorAll(sel) {
    const out = [];
    const wantClass = sel.startsWith('.') ? sel.slice(1) : null;
    const wantTag = !wantClass ? sel.toUpperCase() : null;
    const walk = (n) => {
      for (const c of n.children || []) {
        if (c.nodeType === 1) {
          if ((wantClass && c.classList.contains(wantClass)) || (wantTag && c.tagName === wantTag)) {
            out.push(c);
          }
          walk(c);
        }
      }
    };
    walk(this);
    return out;
  }
}

function makeFakeClock(startMs) {
  let now = startMs;
  let nextId = 1;
  const timers = new Map();
  function setTimeoutFake(fn, delay) {
    const id = nextId++;
    timers.set(id, { id, fn, at: now + Math.max(0, Number(delay) || 0) });
    return id;
  }
  function clearTimeoutFake(id) {
    timers.delete(id);
  }
  function advance(ms) {
    const target = now + ms;
    while (true) {
      let earliest = null;
      for (const t of timers.values()) {
        if (t.at <= target && (!earliest || t.at < earliest.at || (t.at === earliest.at && t.id < earliest.id))) {
          earliest = t;
        }
      }
      if (!earliest) break;
      timers.delete(earliest.id);
      now = earliest.at;
      earliest.fn();
    }
    now = target;
  }
  return {
    now: () => now,
    setTimeout: setTimeoutFake,
    clearTimeout: clearTimeoutFake,
    advance,
    pendingCount: () => timers.size,
  };
}

async function flushMicrotasks(turns = 12) {
  for (let i = 0; i < turns; i++) await Promise.resolve();
}

function deferred() {
  let resolve, reject;
  const promise = new Promise((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

async function main() {
  const clock = makeFakeClock(1_700_000_000_000);
  const elements = new Map();
  const byId = (id) => {
    if (!elements.has(id)) {
      const tag = id === 'dv-grid' ? 'table' : id === 'dv-page-size' || id === 'dv-org' ? 'select' : id === 'dv-search' ? 'input' : 'div';
      const el = new FakeElement(tag, id);
      if (id === 'dv-grid') {
        const thead = new FakeElement('thead');
        const tbody = new FakeElement('tbody');
        el.appendChild(thead);
        el.appendChild(tbody);
        el.tHead = thead;
        el.tBodies = [tbody];
      }
      elements.set(id, el);
    }
    return elements.get(id);
  };

  // Pre-seed required DOM IDs.
  for (const id of [
    'dv-grid', 'dv-search', 'dv-page-size', 'dv-org', 'dv-prev', 'dv-next', 'dv-refresh',
    'dv-cols-dialog', 'dv-cols-btn', 'dv-total', 'dv-pager-range', 'dv-grid-status',
    'dv-grid-error', 'dv-globe-error', 'dv-map-status', 'dv-mesh-body', 'dv-mesh-meta',
    'dv-mesh-note', 'dv-mesh-wrap', 'dv-mesh', 'dv-mesh-tip', 'dv-mesh-legend', 'dv-mesh-controls',
    'devices-content', 'devices-unavailable', 'devices-invited-gate', 'dv-viz-globe', 'dv-viz-mesh',
  ]) {
    byId(id);
  }

  let view = 'devices';
  let authEpoch = 1;
  let refreshDeviceViewCalls = 0;
  const listeners = new Map();
  const docListeners = new Map();
  const state = {
    authEpoch: 1,
    deviceView: {
      available: true,
      status: { connected: true, node_id: 'self-node', name: 'my-pc', overlay_ip: '100.64.0.10' },
      peers: [
        { node_id: 'n1', agent_id: 'aaaaaaaaaaaaaaaaaaaaaaaa', name: 'alpha', overlay_ip: '100.64.0.1', online: true, connection: 'direct', rtt_ms: 20 },
        { node_id: 'n2', agent_id: 'bbbbbbbbbbbbbbbbbbbbbbbb', name: 'beta', overlay_ip: '100.64.0.2', online: true, connection: 'relay', rtt_ms: 45 },
        { node_id: 'n3', agent_id: 'cccccccccccccccccccccccc', name: 'gamma', overlay_ip: '100.64.0.3', online: false, connection: 'offline', rtt_ms: null },
      ],
      orgs: [{ label: 'primary', primary: true, connected: true, agent_id: 'self-aid' }],
    },
  };

  let devicesPage = {
    page: 1,
    per_page: 25,
    total: 4,
    total_pages: 1,
    items: [
      { kind: 'agent', id: 'self-aid', name: 'my-pc', presence: 'online', overlay_ip: '100.64.0.10', is_self: true },
      { kind: 'agent', id: 'aaaaaaaaaaaaaaaaaaaaaaaa', name: 'alpha', presence: 'online', overlay_ip: '100.64.0.1', overlay_node_id: 'n1', is_self: false },
      { kind: 'agent', id: 'bbbbbbbbbbbbbbbbbbbbbbbb', name: 'beta', presence: 'online', overlay_ip: '100.64.0.2', overlay_node_id: 'n2', is_self: false },
      { kind: 'agent', id: 'cccccccccccccccccccccccc', name: 'gamma', presence: 'offline', overlay_ip: '100.64.0.3', overlay_node_id: 'n3', is_self: false },
    ],
  };

  let pingHandler = async (args) => ({ overlay_ip: args.target, rtt_ms: args.target === '100.64.0.1' ? 12.2 : 31.8 });
  let devicesHandler = async () => devicesPage;
  const pingCalls = [];

  const FakeDate = class extends Date {
    constructor(...args) {
      super(...(args.length ? args : [clock.now()]));
    }
    static now() {
      return clock.now();
    }
  };

  const doc = {
    visibilityState: 'visible',
    createElement: (tag) => new FakeElement(tag),
    createElementNS: (_ns, tag) => new FakeElement(tag),
    createTextNode: (text) => new FakeText(text),
    querySelectorAll: () => [],
    addEventListener(type, fn) {
      (docListeners.get(type) || docListeners.set(type, []).get(type)).push(fn);
    },
    dispatch(type, ev) {
      for (const fn of docListeners.get(type) || []) fn(ev || {});
    },
  };

  const realm = {
    Date: FakeDate,
    setTimeout: clock.setTimeout,
    clearTimeout: clock.clearTimeout,
    document: doc,
    navigator: {},
    window: {
      localStorage: {
        _map: new Map(),
        getItem(k) { return this._map.has(k) ? this._map.get(k) : null; },
        setItem(k, v) { this._map.set(k, String(v)); },
        removeItem(k) { this._map.delete(k); },
      },
      addEventListener() {},
      MeshHarbor: {
        $: byId,
        invoke: async (cmd, args) => {
          if (cmd === 'cmd_devices') return devicesHandler(args);
          if (cmd === 'cmd_mesh') return { enabled: false };
          if (cmd === 'cmd_ping') {
            pingCalls.push(args);
            return pingHandler(args);
          }
          return {};
        },
        show(el) { if (el) el.hidden = false; },
        hide(el) { if (el) el.hidden = true; },
        fmtRelative: () => 'just now',
        fmtLocaleDateTime: (ms) => new Date(ms).toISOString(),
        on(ev, fn) { (listeners.get(ev) || listeners.set(ev, []).get(ev)).push(fn); },
        get(k) { return k === 'authEpoch' ? authEpoch : state[k]; },
        isPersonalSignedIn: () => true,
        isInvitedOnly: () => false,
        navigate() {},
        currentView: () => view,
        refreshDeviceView: async () => { refreshDeviceViewCalls += 1; },
        Mesh: { create: () => ({ render() {}, rerender() {} }) },
      },
    },
  };
  realm.window.document = doc;
  realm.globalThis = realm;

  const ctx = vm.createContext(realm);
  vm.runInContext(fs.readFileSync(path.join(frontDir, 'grid.js'), 'utf8'), ctx);
  vm.runInContext(fs.readFileSync(path.join(frontDir, 'devices.js'), 'utf8'), ctx);

  const { CONN_PROBE_INTERVAL_MS, PING_RESULT_TTL_MS } = realm.window.MeshHarborDevices;
  assert.equal(CONN_PROBE_INTERVAL_MS, 15000);
  assert.equal(PING_RESULT_TTL_MS, 8000);

  // Helper to inspect rows rendered in #dv-grid tbody.
  function rowByKey(key) {
    const tbody = byId('dv-grid').querySelector('tbody');
    return tbody.children.find((tr) => tr.dataset.key === key);
  }
  function connRttSpan(key) {
    const tr = rowByKey(key);
    const td = tr.children.find((c) => c.classList.contains('dv-col-conn'));
    return td.children[1]; // [badge, rtt, note]
  }
  function pingControls(key) {
    const tr = rowByKey(key);
    const td = tr.children.find((c) => c.classList.contains('ping-cell'));
    return { btn: td.children[0], out: td.children[2] };
  }

  // Boot DOMContentLoaded and enter Devices view.
  doc.dispatch('DOMContentLoaded');
  doc.dispatch('meshharbor:view', { detail: 'devices' });
  await flushMicrotasks();

  // 1) Initial load + automatic probe updates Connection column RTT for online peers only
  //    (skips self and offline gamma).
  assert.deepEqual(pingCalls.map((c) => c.target), ['100.64.0.1', '100.64.0.2']);
  assert.equal(connRttSpan('agent:aaaaaaaaaaaaaaaaaaaaaaaa').textContent, ' · 12 ms');
  assert.equal(connRttSpan('agent:bbbbbbbbbbbbbbbbbbbbbbbb').textContent, ' · 32 ms');
  assert.equal(connRttSpan('agent:cccccccccccccccccccccccc').textContent, '');
  assert.equal(connRttSpan('agent:aaaaaaaaaaaaaaaaaaaaaaaa').classList.contains('is-probing'), false);

  // 2) Automatic periodic refresh every CONN_PROBE_INTERVAL_MS (15s), silent (no ' · …' flicker).
  pingCalls.length = 0;
  let periodicAlpha = deferred();
  let periodicBeta = deferred();
  pingHandler = (args) => (args.target === '100.64.0.1' ? periodicAlpha.promise : periodicBeta.promise);
  clock.advance(CONN_PROBE_INTERVAL_MS);
  await flushMicrotasks();
  assert.deepEqual(pingCalls.map((c) => c.target), ['100.64.0.1', '100.64.0.2']);
  // Background auto-probe keeps previous value visible while probing (no flicker).
  assert.equal(connRttSpan('agent:aaaaaaaaaaaaaaaaaaaaaaaa').textContent, ' · 12 ms');
  assert.equal(connRttSpan('agent:aaaaaaaaaaaaaaaaaaaaaaaa').classList.contains('is-probing'), false);
  periodicAlpha.resolve({ overlay_ip: '100.64.0.1', rtt_ms: 8.7 });
  periodicBeta.resolve({ overlay_ip: '100.64.0.2', rtt_ms: 29.1 });
  await flushMicrotasks();
  assert.equal(connRttSpan('agent:aaaaaaaaaaaaaaaaaaaaaaaa').textContent, ' · 9 ms');
  assert.equal(connRttSpan('agent:bbbbbbbbbbbbbbbbbbbbbbbb').textContent, ' · 29 ms');

  // 3) Clicking #dv-refresh refreshes deviceView + devices AND immediately shows ' · …'
  //    then updates live, AND probes any newly added row returned by cmd_devices!
  pingCalls.length = 0;
  refreshDeviceViewCalls = 0;
  const manualAlpha = deferred();
  const manualBeta = deferred();
  const manualDelta = deferred();
  const manualDevices = deferred();
  pingHandler = (args) => {
    if (args.target === '100.64.0.1') return manualAlpha.promise;
    if (args.target === '100.64.0.2') return manualBeta.promise;
    if (args.target === '100.64.0.4') return manualDelta.promise;
    throw new Error('unexpected target ' + args.target);
  };
  devicesHandler = () => manualDevices.promise;

  byId('dv-refresh').click();
  await flushMicrotasks();
  assert.equal(refreshDeviceViewCalls, 1, 'Refresh must trigger R.refreshDeviceView()');
  assert.equal(connRttSpan('agent:aaaaaaaaaaaaaaaaaaaaaaaa').textContent, ' · …');
  assert.equal(connRttSpan('agent:aaaaaaaaaaaaaaaaaaaaaaaa').classList.contains('is-probing'), true);
  assert.equal(connRttSpan('agent:bbbbbbbbbbbbbbbbbbbbbbbb').textContent, ' · …');

  // While alpha & beta are still probing, cmd_devices resolves with a brand-new peer delta!
  state.deviceView.peers.push({
    node_id: 'n4',
    agent_id: 'dddddddddddddddddddddddd',
    name: 'delta',
    overlay_ip: '100.64.0.4',
    online: true,
    connection: 'direct',
    rtt_ms: null,
  });
  devicesPage = {
    ...devicesPage,
    total: 5,
    items: [
      ...devicesPage.items,
      { kind: 'agent', id: 'dddddddddddddddddddddddd', name: 'delta', presence: 'online', overlay_ip: '100.64.0.4', overlay_node_id: 'n4', is_self: false },
    ],
  };
  manualDevices.resolve(devicesPage);
  await flushMicrotasks();

  // Finish alpha & beta -> pendingRescan automatically probes newly visible delta!
  manualAlpha.resolve({ overlay_ip: '100.64.0.1', rtt_ms: 5.4 });
  manualBeta.resolve({ overlay_ip: '100.64.0.2', rtt_ms: 21.6 });
  await flushMicrotasks();
  assert.equal(connRttSpan('agent:aaaaaaaaaaaaaaaaaaaaaaaa').textContent, ' · 5 ms');
  assert.equal(connRttSpan('agent:aaaaaaaaaaaaaaaaaaaaaaaa').classList.contains('is-probing'), false);
  assert.equal(connRttSpan('agent:bbbbbbbbbbbbbbbbbbbbbbbb').textContent, ' · 22 ms');
  assert.ok(pingCalls.some((c) => c.target === '100.64.0.4'), 'Newly arrived row must be probed after manual Refresh');
  assert.equal(connRttSpan('agent:dddddddddddddddddddddddd').textContent, ' · …');
  manualDelta.resolve({ overlay_ip: '100.64.0.4', rtt_ms: 14.0 });
  await flushMicrotasks();
  assert.equal(connRttSpan('agent:dddddddddddddddddddddddd').textContent, ' · 14 ms');
  assert.equal(connRttSpan('agent:dddddddddddddddddddddddd').classList.contains('is-probing'), false);

  // 4) Ping column: displays RTT, updates Connection RTT, and auto-clears after PING_RESULT_TTL_MS (8s).
  devicesHandler = async () => devicesPage;
  pingHandler = async () => ({ overlay_ip: '100.64.0.1', rtt_ms: 18.4 });
  const alphaPing = pingControls('agent:aaaaaaaaaaaaaaaaaaaaaaaa');
  alphaPing.btn.click();
  await flushMicrotasks();
  assert.equal(alphaPing.out.textContent, '18.4 ms');
  assert.equal(alphaPing.out.classList.contains('ok'), true);
  assert.equal(connRttSpan('agent:aaaaaaaaaaaaaaaaaaaaaaaa').textContent, ' · 18 ms');

  // Re-clicking Ping after 4s resets the 8s auto-clear timer cleanly (must still be visible at +4s+5s = 9s).
  clock.advance(4000);
  assert.equal(alphaPing.out.textContent, '18.4 ms');
  pingHandler = async () => ({ overlay_ip: '100.64.0.1', rtt_ms: 7.2 });
  alphaPing.btn.click();
  await flushMicrotasks();
  assert.equal(alphaPing.out.textContent, '7.2 ms');
  clock.advance(5000);
  await flushMicrotasks();
  assert.equal(alphaPing.out.textContent, '7.2 ms', 'Repeat Ping must reset the auto-clear deadline');
  clock.advance(3000);
  await flushMicrotasks();
  assert.equal(alphaPing.out.textContent, '', 'Ping result must auto-clear after PING_RESULT_TTL_MS');
  assert.equal(alphaPing.out.classList.contains('ok'), false);

  // 5) Failed Ping also auto-clears after PING_RESULT_TTL_MS.
  pingHandler = async () => { throw new Error('timeout'); };
  alphaPing.btn.click();
  await flushMicrotasks();
  assert.match(alphaPing.out.textContent, /failed/);
  assert.equal(alphaPing.out.classList.contains('err'), true);
  clock.advance(PING_RESULT_TTL_MS);
  await flushMicrotasks();
  assert.equal(alphaPing.out.textContent, '');
  assert.equal(alphaPing.out.classList.contains('err'), false);

  // 6) Leaving Devices view stops periodic Connection probes cleanly.
  pingCalls.length = 0;
  view = 'overview';
  doc.dispatch('meshharbor:view', { detail: 'overview' });
  clock.advance(CONN_PROBE_INTERVAL_MS * 3);
  await flushMicrotasks();
  assert.equal(pingCalls.length, 0, 'No background probes should run off the Devices view');

  // 7) identityReset cancels any pending Ping expiry timer without throwing.
  view = 'devices';
  doc.dispatch('meshharbor:view', { detail: 'devices' });
  pingHandler = async () => ({ overlay_ip: '100.64.0.1', rtt_ms: 11.1 });
  await flushMicrotasks();
  pingControls('agent:aaaaaaaaaaaaaaaaaaaaaaaa').btn.click();
  await flushMicrotasks();
  assert.equal(pingControls('agent:aaaaaaaaaaaaaaaaaaaaaaaa').out.textContent, '11.1 ms');
  for (const fn of listeners.get('identityReset') || []) fn();
  clock.advance(PING_RESULT_TTL_MS * 2);
  await flushMicrotasks();

  console.log('devices-latency-and-ping: ok');
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
