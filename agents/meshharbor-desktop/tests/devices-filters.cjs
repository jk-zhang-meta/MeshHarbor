// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//
// Headless tests for Desktop Devices view two-tier filter strip:
//  1) Static DOM/security checks (#dv-filters in index.html, zero innerHTML/setInterval).
//  2) Pure helpers: buildDevicesQueryPayload, rowMatchesLinkFilter (incl. stalled -> blocked),
//     filterRowsLocally.
//  3) Live DOM wiring: quick pills (All/Online/Offline/Owned/Invited), OS/Role server forwarding,
//     local Link filter against live PeerInfo without breaking live updates or adding timers,
//     facet pill counts, Reset button, and identityReset cleanup.
'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const frontDir = path.join(__dirname, '..', 'src', 'front');
const devicesSrc = fs.readFileSync(path.join(frontDir, 'devices.js'), 'utf8');
const htmlSrc = fs.readFileSync(path.join(frontDir, 'index.html'), 'utf8');
const i18nMod = require(path.join(frontDir, 'i18n.js'));

function makeEl(tag = 'div', id = '') {
  const listeners = new Map();
  const classes = new Set();
  const attrs = new Map();
  const el = {
    tagName: tag.toUpperCase(),
    id,
    hidden: false,
    disabled: false,
    value: '',
    textContent: '',
    title: '',
    dataset: {},
    style: {},
    children: [],
    classList: {
      add: (...xs) => xs.forEach((x) => classes.add(x)),
      remove: (...xs) => xs.forEach((x) => classes.delete(x)),
      toggle: (x, force) => {
        const on = force === undefined ? !classes.has(x) : Boolean(force);
        if (on) classes.add(x); else classes.delete(x);
        return on;
      },
      contains: (x) => classes.has(x),
    },
    set className(v) {
      classes.clear();
      String(v || '').split(/\s+/).filter(Boolean).forEach((x) => classes.add(x));
    },
    get className() {
      return [...classes].join(' ');
    },
    setAttribute(k, v) { attrs.set(k, String(v)); },
    getAttribute(k) { return attrs.get(k) ?? null; },
    removeAttribute(k) { attrs.delete(k); },
    appendChild(c) { this.children.push(c); return c; },
    append(...kids) { kids.forEach((k) => this.children.push(k)); },
    replaceChildren(...kids) { this.children = [...kids]; },
    addEventListener(ev, fn) {
      (listeners.get(ev) || listeners.set(ev, []).get(ev)).push(fn);
    },
    dispatch(ev, extra) {
      for (const fn of listeners.get(ev) || []) fn(Object.assign({ type: ev, preventDefault() {}, stopPropagation() {} }, extra));
    },
    click() { this.dispatch('click'); },
    querySelectorAll(sel) {
      if (sel === '.dv-pill') return this.children.filter((c) => c.classList && c.classList.contains('dv-pill'));
      return [];
    },
    querySelector() { return null; },
  };
  return el;
}

async function flushMicrotasks(n = 20) {
  for (let i = 0; i < n; i++) await Promise.resolve();
}

function checkStaticContracts() {
  assert.doesNotMatch(devicesSrc, /\.innerHTML\b/, 'devices.js must never use innerHTML');
  assert.doesNotMatch(devicesSrc, /\bsetInterval\s*\(/, 'devices.js must never use setInterval');
  for (const id of ['dv-filters', 'dv-filter-pills', 'dv-filter-os', 'dv-filter-link', 'dv-filter-role', 'dv-filter-reset']) {
    assert.ok(htmlSrc.includes(`id="${id}"`), `index.html missing #${id}`);
  }
  for (const pill of ['all', 'online', 'offline', 'owned', 'invited']) {
    assert.ok(htmlSrc.includes(`data-dv-pill="${pill}"`), `index.html missing pill ${pill}`);
  }
  // Ensure EN and ZH-CN parity for all dv.filters.* keys.
  const enKeys = Object.keys(i18nMod.MESSAGES.en).filter((k) => k.startsWith('dv.filters.'));
  const zhKeys = Object.keys(i18nMod.MESSAGES['zh-CN']).filter((k) => k.startsWith('dv.filters.'));
  assert.ok(enKeys.length >= 14, 'Expected dv.filters.* i18n keys');
  assert.deepEqual(enKeys.sort(), zhKeys.sort());
}

async function checkRuntimeFilters() {
  const byId = new Map();
  for (const id of [
    'devices-unavailable', 'devices-invited-gate', 'dv-btn-signin-own', 'devices-content',
    'dv-org', 'dv-grid', 'dv-search', 'dv-page-size', 'dv-prev', 'dv-next',
    'dv-refresh', 'dv-cols-btn', 'dv-cols-dialog', 'dv-total', 'dv-pager-range',
    'dv-grid-status', 'dv-grid-error', 'dv-globe-error', 'dv-map-status',
    'dv-mesh-wrap', 'dv-mesh', 'dv-mesh-tip', 'dv-mesh-legend', 'dv-mesh-controls',
    'dv-mesh-note', 'dv-mesh-body', 'dv-mesh-meta', 'dv-viz-globe', 'dv-viz-mesh',
    'dv-viz-switch', 'dv-globe-card', 'dv-panel-globe', 'dv-panel-mesh', 'dv-viz-title',
    'dv-filters', 'dv-filter-pills', 'dv-filter-os', 'dv-filter-link', 'dv-filter-role', 'dv-filter-reset',
  ]) {
    const tag = id.startsWith('dv-filter-') && id !== 'dv-filter-pills' && id !== 'dv-filter-reset'
      ? 'select'
      : id === 'dv-filter-reset'
        ? 'button'
        : 'div';
    byId.set(id, makeEl(tag, id));
  }
  byId.get('dv-filter-reset').hidden = true;

  const pillsRoot = byId.get('dv-filter-pills');
  const pillMap = {};
  for (const kind of ['all', 'online', 'offline', 'owned', 'invited']) {
    const btn = makeEl('button');
    btn.className = 'dv-pill' + (kind === 'all' ? ' is-active' : '');
    btn.dataset.dvPill = kind;
    pillsRoot.appendChild(btn);
    pillMap[kind] = btn;
  }

  const docListeners = new Map();
  const storeListeners = Object.create(null);
  const invoked = [];
  const renderedPages = [];
  let timerCount = 0;

  const dvState = {
    available: true,
    status: { node_id: 'self-1', name: 'my-laptop', connected: true, orgs: [{ label: 'primary', primary: true, enabled: true }] },
    peers: [
      { node_id: 'n-direct', agent_id: 'a-direct', name: 'tokyo', overlay_ip: '100.64.0.2', online: true, connection: 'direct', rtt_ms: 28 },
      { node_id: 'n-relay', agent_id: 'a-relay', name: 'hk', overlay_ip: '100.64.0.3', online: true, connection: 'relay', rtt_ms: 85 },
      { node_id: 'n-stalled', agent_id: 'a-stalled', name: 'gz', overlay_ip: '100.64.0.4', online: true, connection: 'direct', stalled: true },
    ],
  };

  const serverItems = [
    { kind: 'agent', id: 'self-1', name: 'my-laptop', os: 'macos', presence: 'online', is_online: true, is_self: true, overlay_ip: '100.64.0.1' },
    { kind: 'agent', id: 'a-direct', name: 'tokyo', os: 'linux', presence: 'online', is_online: true, overlay_node_id: 'n-direct', overlay_ip: '100.64.0.2', vpn_role: 'exit' },
    { kind: 'agent', id: 'a-relay', name: 'hk', os: 'windows', presence: 'online', is_online: true, overlay_node_id: 'n-relay', overlay_ip: '100.64.0.3', is_relay: true },
    { kind: 'agent', id: 'a-stalled', name: 'gz', os: 'linux', presence: 'stale', is_online: false, overlay_node_id: 'n-stalled', overlay_ip: '100.64.0.4', gpu_server: true },
  ];

  const doc = {
    hidden: false,
    visibilityState: 'visible',
    activeElement: null,
    getElementById: (id) => byId.get(id) || null,
    createElement: (tag) => makeEl(tag),
    createTextNode: (txt) => ({ nodeType: 3, data: String(txt), textContent: String(txt) }),
    addEventListener(ev, fn) {
      (docListeners.get(ev) || docListeners.set(ev, []).get(ev)).push(fn);
    },
    dispatch(ev, detail) {
      for (const fn of docListeners.get(ev) || []) fn({ type: ev, detail });
    },
  };

  const timers = new Map();
  let nextTimerId = 1;
  const realm = {
    document: doc,
    console,
    Date,
    setTimeout(fn, delay) {
      const id = nextTimerId++;
      timers.set(id, { fn, delay });
      timerCount = timers.size;
      return id;
    },
    clearTimeout(id) {
      timers.delete(id);
      timerCount = timers.size;
    },
    setInterval() { throw new Error('devices.js must never call setInterval'); },
    clearInterval() {},
    window: {
      document: doc,
      MeshHarborI18n: i18nMod,
      MeshHarbor: {
        $: (id) => byId.get(id) || null,
        show: (el) => { if (el) el.hidden = false; },
        hide: (el) => { if (el) el.hidden = true; },
        fmtRelative: () => 'now',
        on: (k, fn) => { (storeListeners[k] || (storeListeners[k] = [])).push(fn); },
        get: (k) => (k === 'deviceView' ? dvState : k === 'authEpoch' ? 1 : null),
        isPersonalSignedIn: () => true,
        isPersonalAuthorized: () => true,
        isInvitedOnly: () => false,
        navigate: () => {},
        currentView: () => 'devices',
        Grid: {
          create: () => ({
            render: (rows) => renderedPages.push(rows.map((r) => r.id)),
            patchLive: () => {},
            setSort: () => {},
            setStorageKey: () => {},
            customized: () => false,
            openChooser: () => {},
          }),
        },
        Mesh: {
          create: () => ({ render: () => {}, rerender: () => {} }),
        },
        invoke: async (cmd, payload) => {
          invoked.push({ cmd, payload });
          if (cmd === 'cmd_devices') {
            return {
              org: 'primary',
              items: serverItems,
              total: serverItems.length,
              page: 1,
              per_page: 25,
              total_pages: 1,
              overlay: 'ok',
              acl_mode: 'off',
              facets: { total: 4, online: 3, stale: 1, offline: 0, owned: 3, invited: 1, ephemeral: 0 },
            };
          }
          if (cmd === 'cmd_mesh') return { enabled: false };
          return {};
        },
      },
    },
  };
  realm.window.localStorage = { getItem: () => null, setItem: () => {} };
  realm.globalThis = realm;

  vm.runInContext(devicesSrc, vm.createContext(realm));
  doc.dispatch('DOMContentLoaded');
  doc.dispatch('meshharbor:view', 'devices');
  await flushMicrotasks();

  const api = realm.window.MeshHarborDevices;

  // Pure helper assertions (clone out of VM realm for node:assert strict prototype match).
  const payload = Object.assign({}, api.buildDevicesQueryPayload({ page: 1, perPage: 25, q: 'tok', sort: 'name', dir: 'asc', presence: 'online', access: 'owned', os: 'linux', role: 'vpn' }, ''));
  assert.deepEqual(payload, {
    org: '', page: 1, perPage: 25, q: 'tok', sort: 'name', dir: 'asc',
    presence: 'online', access: 'owned', os: 'linux', role: 'vpn', tag: null,
  });

  // Facet counts rendered onto quick pills.
  const pillText = (btn) => btn.children.map((c) => c.textContent || c.data || '').join(' ');
  assert.ok(pillText(pillMap.all).includes('4'), 'All pill should show facet total 4');
  assert.ok(pillText(pillMap.online).includes('3'), 'Online pill should show facet online 3');
  assert.equal(byId.get('dv-filter-reset').hidden, true, 'Reset button stays hidden when no filter is active');

  // Click Online pill -> forwards presence='online' to cmd_devices & unhides Reset.
  invoked.length = 0;
  pillMap.online.click();
  await flushMicrotasks();
  const onlineReq = invoked.find((x) => x.cmd === 'cmd_devices');
  assert.equal(onlineReq.payload.presence, 'online');
  assert.equal(byId.get('dv-filter-reset').hidden, false, 'Reset button must appear when filter is active');

  // Change OS & Role selects -> forward os='linux' and role='gpu'.
  invoked.length = 0;
  byId.get('dv-filter-os').value = 'linux';
  byId.get('dv-filter-os').dispatch('change');
  await flushMicrotasks();
  assert.equal(invoked.find((x) => x.cmd === 'cmd_devices').payload.os, 'linux');

  invoked.length = 0;
  byId.get('dv-filter-role').value = 'gpu';
  byId.get('dv-filter-role').dispatch('change');
  await flushMicrotasks();
  assert.equal(invoked.find((x) => x.cmd === 'cmd_devices').payload.role, 'gpu');

  // Local Link filter -> filters live PeerInfo without sending a new cmd_devices RPC!
  invoked.length = 0;
  const timersBeforeLink = timerCount;
  byId.get('dv-filter-link').value = 'direct';
  byId.get('dv-filter-link').dispatch('change');
  assert.equal(invoked.length, 0, 'Local link filter must not fire extra cmd_devices RPC');
  assert.equal(timerCount, timersBeforeLink, 'Local link filter must create zero new timers');
  assert.deepEqual(Array.from(renderedPages[renderedPages.length - 1]), ['a-direct'], 'Direct link filter keeps only non-stalled direct peer');

  // Stalled direct peer matches link='blocked'!
  byId.get('dv-filter-link').value = 'blocked';
  byId.get('dv-filter-link').dispatch('change');
  assert.deepEqual(Array.from(renderedPages[renderedPages.length - 1]), ['a-stalled'], 'Blocked link filter catches stalled peer');

  // Click Reset -> clears all filters and requeries cleanly.
  invoked.length = 0;
  byId.get('dv-filter-reset').click();
  await flushMicrotasks();
  assert.deepEqual(Object.assign({}, api.getFilterState()), { presence: '', access: '', os: '', role: '', link: '' });
  assert.equal(byId.get('dv-filter-reset').hidden, true);
  const resetReq = invoked.find((x) => x.cmd === 'cmd_devices');
  assert.equal(resetReq.payload.presence, null);
  assert.equal(resetReq.payload.os, null);
  assert.equal(resetReq.payload.role, null);

  // identityReset clears filters & timers cleanly.
  pillMap.invited.click();
  await flushMicrotasks();
  assert.equal(api.getFilterState().access, 'invited');
  for (const fn of storeListeners.identityReset || []) fn();
  assert.deepEqual(Object.assign({}, api.getFilterState()), { presence: '', access: '', os: '', role: '', link: '' });
  assert.equal(timerCount, 0, 'identityReset must leave zero active timers');
}

async function main() {
  checkStaticContracts();
  await checkRuntimeFilters();
  console.log('devices-filters.cjs: all assertions passed');
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
