// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//
// Headless unit test for Devices view:
//  1) Daemon-driven automatic Connection RTT refresh via deviceView (no duplicate frontend ping loop).
//  2) Manual #dv-refresh re-probing (bounded concurrency = 2 even on rapid clicks, skips blocked/offline/absent
//     peers, awaits both cmd_devices and refreshDeviceView to catch newly reachable peers).
//  3) Ping column auto-expiry after 8s (reset on repeat click, error expiry, org-switch isolation).
//  4) Daemon recovery (available: false -> true) automatically restarts Devices refresh.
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
  };
}

async function flushMicrotasks(turns = 16) {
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
  const emit = (ev, payload) => {
    for (const fn of listeners.get(ev) || []) fn(payload);
  };

  const state = {
    authEpoch: 1,
    deviceView: {
      available: true,
      status: { connected: true, node_id: 'self-node', name: 'my-pc', overlay_ip: '100.64.0.10' },
      peers: [
        { node_id: 'n1', agent_id: 'aaaaaaaaaaaaaaaaaaaaaaaa', org: '', name: 'alpha', overlay_ip: '100.64.0.1', online: true, connection: 'direct', rtt_ms: 20 },
        { node_id: 'n2', agent_id: 'bbbbbbbbbbbbbbbbbbbbbbbb', org: '', name: 'beta', overlay_ip: '100.64.0.2', online: true, connection: 'relay', rtt_ms: 45 },
        { node_id: 'n3', agent_id: 'cccccccccccccccccccccccc', org: '', name: 'gamma', overlay_ip: '100.64.0.3', online: false, connection: 'offline', rtt_ms: null },
        { node_id: 'n4', agent_id: 'dddddddddddddddddddddddd', org: '', name: 'blocked-peer', overlay_ip: '100.64.0.4', online: false, connection: 'blocked', rtt_ms: null },
        { node_id: 'n-orgb', agent_id: 'eeeeeeeeeeeeeeeeeeeeeeee', org: 'org-b', name: 'orgb-alpha', overlay_ip: '100.64.0.1', online: true, connection: 'direct', rtt_ms: 6 },
      ],
      orgs: [
        { label: 'primary', primary: true, connected: true, agent_id: 'self-aid' },
        { label: 'org-b', primary: false, connected: true, agent_id: 'self-aid-b' },
      ],
    },
  };

  let devicesPagePrimary = {
    page: 1,
    per_page: 25,
    total: 6,
    total_pages: 1,
    items: [
      { kind: 'agent', id: 'self-aid', name: 'my-pc', presence: 'online', overlay_ip: '100.64.0.10', is_self: true },
      { kind: 'agent', id: 'aaaaaaaaaaaaaaaaaaaaaaaa', name: 'alpha', presence: 'online', overlay_ip: '100.64.0.1', overlay_node_id: 'n1', is_self: false },
      { kind: 'agent', id: 'bbbbbbbbbbbbbbbbbbbbbbbb', name: 'beta', presence: 'online', overlay_ip: '100.64.0.2', overlay_node_id: 'n2', is_self: false },
      { kind: 'agent', id: 'cccccccccccccccccccccccc', name: 'gamma', presence: 'offline', overlay_ip: '100.64.0.3', overlay_node_id: 'n3', is_self: false },
      { kind: 'agent', id: 'dddddddddddddddddddddddd', name: 'blocked-peer', presence: 'online', overlay_ip: '100.64.0.4', overlay_node_id: 'n4', is_self: false },
      { kind: 'agent', id: 'ffffffffffffffffffffffff', name: 'absent-peer', presence: 'online', overlay_ip: '100.64.0.99', overlay_node_id: 'n-absent', is_self: false },
    ],
  };
  const devicesPageOrgB = {
    page: 1,
    per_page: 25,
    total: 1,
    total_pages: 1,
    items: [
      { kind: 'agent', id: 'eeeeeeeeeeeeeeeeeeeeeeee', name: 'orgb-alpha', presence: 'online', overlay_ip: '100.64.0.1', overlay_node_id: 'n-orgb', is_self: false },
    ],
  };

  let inFlightPings = 0;
  let maxConcurrentPings = 0;
  let pingHandler = async (args) => ({ overlay_ip: args.target, rtt_ms: args.target === '100.64.0.1' ? 12.2 : 31.8 });
  let devicesHandler = async (args) => (args && args.org === 'org-b' ? devicesPageOrgB : devicesPagePrimary);
  let refreshDeviceViewHandler = async () => { refreshDeviceViewCalls += 1; };
  const pingCalls = [];
  const deviceCalls = [];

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
          if (cmd === 'cmd_devices') {
            deviceCalls.push(args);
            return devicesHandler(args);
          }
          if (cmd === 'cmd_mesh') return { enabled: false };
          if (cmd === 'cmd_ping') {
            pingCalls.push(args);
            inFlightPings += 1;
            maxConcurrentPings = Math.max(maxConcurrentPings, inFlightPings);
            try {
              return await pingHandler(args);
            } finally {
              inFlightPings -= 1;
            }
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
        refreshDeviceView: () => refreshDeviceViewHandler(),
        Mesh: { create: () => ({ render() {}, rerender() {} }) },
      },
    },
  };
  realm.window.document = doc;
  realm.globalThis = realm;

  const ctx = vm.createContext(realm);
  vm.runInContext(fs.readFileSync(path.join(frontDir, 'grid.js'), 'utf8'), ctx);
  vm.runInContext(fs.readFileSync(path.join(frontDir, 'devices.js'), 'utf8'), ctx);

  const { CONN_PROBE_CONCURRENCY, PING_RESULT_TTL_MS } = realm.window.MeshHarborDevices;
  assert.equal(CONN_PROBE_CONCURRENCY, 2);
  assert.equal(PING_RESULT_TTL_MS, 8000);

  function rowByKey(key) {
    const tbody = byId('dv-grid').querySelector('tbody');
    return tbody.children.find((tr) => tr.dataset.key === key);
  }
  function connRttSpan(key) {
    const tr = rowByKey(key);
    const td = tr.children.find((c) => c.classList.contains('dv-col-conn'));
    return td.children[1];
  }
  function pingControls(key) {
    const tr = rowByKey(key);
    const td = tr.children.find((c) => c.classList.contains('ping-cell'));
    return { btn: td.children[0], out: td.children[2] };
  }

  doc.dispatch('DOMContentLoaded');
  doc.dispatch('meshharbor:view', { detail: 'devices' });
  await flushMicrotasks();

  // 1) Daemon-driven periodic RTT refresh (NO duplicate frontend cmd_ping loop!):
  //    Wait 60s -> zero automatic frontend cmd_ping calls, while daemon deviceView
  //    updates refresh Connection RTT seamlessly.
  clock.advance(60_000);
  await flushMicrotasks();
  assert.equal(pingCalls.length, 0, 'Daemon owns periodic RTT probing; frontend must not duplicate cmd_ping loop');
  assert.equal(connRttSpan('agent:aaaaaaaaaaaaaaaaaaaaaaaa').textContent, ' · 20 ms');

  state.deviceView.peers[0].rtt_ms = 14;
  emit('deviceView', state.deviceView);
  assert.equal(connRttSpan('agent:aaaaaaaaaaaaaaaaaaaaaaaa').textContent, ' · 14 ms');

  // 2) Manual #dv-refresh:
  //    - Probes ONLY direct/relay/tunnel live peers (skips offline, blocked, absent).
  //    - Rapid triple-clicks NEVER exceed CONN_PROBE_CONCURRENCY = 2.
  //    - Awaits BOTH cmd_devices and refreshDeviceView to probe newly reachable peers!
  pingCalls.length = 0;
  maxConcurrentPings = 0;
  refreshDeviceViewCalls = 0;
  const pAlpha = deferred();
  const pBeta = deferred();
  const pGamma = deferred();
  const dvDeferred = deferred();
  pingHandler = (args) => {
    if (args.target === '100.64.0.1') return pAlpha.promise;
    if (args.target === '100.64.0.2') return pBeta.promise;
    if (args.target === '100.64.0.3') return pGamma.promise;
    throw new Error('must not ping blocked/absent peer: ' + args.target);
  };
  refreshDeviceViewHandler = () => {
    refreshDeviceViewCalls += 1;
    return dvDeferred.promise;
  };

  // Three rapid Refresh clicks!
  byId('dv-refresh').click();
  byId('dv-refresh').click();
  byId('dv-refresh').click();
  await flushMicrotasks();

  assert.equal(maxConcurrentPings, 2, 'Rapid Refresh clicks must strictly obey CONN_PROBE_CONCURRENCY=2');
  assert.equal(connRttSpan('agent:aaaaaaaaaaaaaaaaaaaaaaaa').textContent, ' · …');
  assert.equal(connRttSpan('agent:aaaaaaaaaaaaaaaaaaaaaaaa').classList.contains('is-probing'), true);
  assert.equal(connRttSpan('agent:bbbbbbbbbbbbbbbbbbbbbbbb').textContent, ' · …');
  assert.equal(pingCalls.some((c) => c.target === '100.64.0.4' || c.target === '100.64.0.99'), false);

  // Delayed refreshDeviceView brings gamma online (offline -> direct)!
  state.deviceView.peers[2].online = true;
  state.deviceView.peers[2].connection = 'direct';
  emit('deviceView', state.deviceView);
  dvDeferred.resolve();
  pAlpha.resolve({ overlay_ip: '100.64.0.1', rtt_ms: 5.4 });
  pBeta.resolve({ overlay_ip: '100.64.0.2', rtt_ms: 21.6 });
  await flushMicrotasks();

  assert.equal(maxConcurrentPings, 2);
  assert.equal(connRttSpan('agent:aaaaaaaaaaaaaaaaaaaaaaaa').textContent, ' · 5 ms');
  assert.equal(connRttSpan('agent:bbbbbbbbbbbbbbbbbbbbbbbb').textContent, ' · 22 ms');
  assert.ok(pingCalls.some((c) => c.target === '100.64.0.3'), 'Newly reachable peer from refreshDeviceView must be probed');
  pGamma.resolve({ overlay_ip: '100.64.0.3', rtt_ms: 17.0 });
  await flushMicrotasks();
  assert.equal(connRttSpan('agent:cccccccccccccccccccccccc').textContent, ' · 17 ms');

  // Fresh daemon rtt_ms supersedes manual override immediately when daemon prober advances.
  state.deviceView.peers[0].rtt_ms = 9;
  emit('deviceView', state.deviceView);
  assert.equal(connRttSpan('agent:aaaaaaaaaaaaaaaaaaaaaaaa').textContent, ' · 9 ms');

  // 3) Ping column auto-clears after 8s, resets on repeat click, clears failures, and
  //    NEVER leaks across an org switch (even with identical overlay IP 100.64.0.1!).
  refreshDeviceViewHandler = async () => {};
  pingHandler = async () => ({ overlay_ip: '100.64.0.1', rtt_ms: 18.4 });
  const alphaPing = pingControls('agent:aaaaaaaaaaaaaaaaaaaaaaaa');
  alphaPing.btn.click();
  await flushMicrotasks();
  assert.equal(alphaPing.out.textContent, '18.4 ms');
  assert.equal(alphaPing.out.classList.contains('ok'), true);

  clock.advance(4000);
  pingHandler = async () => ({ overlay_ip: '100.64.0.1', rtt_ms: 7.2 });
  alphaPing.btn.click();
  await flushMicrotasks();
  assert.equal(alphaPing.out.textContent, '7.2 ms');
  clock.advance(5000);
  await flushMicrotasks();
  assert.equal(alphaPing.out.textContent, '7.2 ms', 'Repeat Ping must reset 8s deadline');
  clock.advance(3000);
  await flushMicrotasks();
  assert.equal(alphaPing.out.textContent, '', 'Ping result must auto-clear after 8s');

  // Failed ping also auto-clears after 8s.
  pingHandler = async () => { throw new Error('timeout'); };
  alphaPing.btn.click();
  await flushMicrotasks();
  assert.match(alphaPing.out.textContent, /failed/);
  clock.advance(PING_RESULT_TTL_MS);
  await flushMicrotasks();
  assert.equal(alphaPing.out.textContent, '');

  // Org switch while Ping is in flight: stale org A result must NEVER overwrite org B!
  const staleOrgPing = deferred();
  pingHandler = () => staleOrgPing.promise;
  alphaPing.btn.click();
  await flushMicrotasks();
  byId('dv-org').value = 'org-b';
  byId('dv-org').dispatch('change');
  await flushMicrotasks();
  assert.equal(connRttSpan('agent:eeeeeeeeeeeeeeeeeeeeeeee').textContent, ' · 6 ms');
  staleOrgPing.resolve({ overlay_ip: '100.64.0.1', rtt_ms: 87.0 });
  await flushMicrotasks();
  assert.equal(connRttSpan('agent:eeeeeeeeeeeeeeeeeeeeeeee').textContent, ' · 6 ms', 'Stale org A Ping must not overwrite org B RTT');
  assert.equal(pingControls('agent:eeeeeeeeeeeeeeeeeeeeeeee').out.textContent, '', 'Stale org A Ping must not show in org B Ping column');

  // 4) Daemon recovery (available: false -> true) automatically restarts Devices refresh!
  state.deviceView = { ...state.deviceView, available: false };
  emit('deviceView', state.deviceView);
  await flushMicrotasks();
  const callsBeforeRecovery = deviceCalls.length;
  state.deviceView = { ...state.deviceView, available: true };
  emit('deviceView', state.deviceView);
  await flushMicrotasks();
  assert.ok(deviceCalls.length > callsBeforeRecovery, 'Daemon available false->true recovery must restart cmd_devices refresh');

  console.log('devices-latency-and-ping: ok');
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
