// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//
// Adversarial regression suite for CodexAudit-3 Desktop fixes:
//  - P0-1: VPN & Settings dirty-form eviction leases + VPN subtab persistence
//  - P0-2 + P0-3 + P1-6: Recording editor serialized saves (1 in-flight + 1 coalesced),
//    definitive save() ok:bool, Back/switch block on failure, monotonic openGen
//  - P1-3: Recording error queued during booting and replayed once signedIn
//  - P1-5: Consent JS display lease released on hide, stale poll rejected, reconciled on resume
//  - P1-8 + P1-9: NetworkMap named webglcontextlost teardown + Devices map pagination generation guard
//  - P1-11 + P1-12 + P1-28: pollStatus pre-dispatch sequencing, hidden daemon-events accumulation &
//    warm-restore reconciliation (preserving unsaved drafts), per-document docGen in leases & ready
'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const desktopDir = path.join(__dirname, '..');
const frontDir = path.join(desktopDir, 'src/front');

async function flushMicrotasks(n = 16) {
  for (let i = 0; i < n; i++) await Promise.resolve();
}

function makeSimpleEl(id, tag = 'div') {
  const listeners = new Map();
  const children = [];
  const classSet = new Set();
  const el = {
    id,
    tagName: tag.toUpperCase(),
    type: tag === 'input' ? 'text' : '',
    hidden: false,
    disabled: false,
    checked: false,
    value: '',
    textContent: '',
    paused: true,
    currentTime: 0,
    scrollHeight: 100,
    scrollTop: 0,
    clientHeight: 100,
    dataset: {},
    style: {},
    children,
    classList: {
      add: (c) => classSet.add(c),
      remove: (c) => classSet.delete(c),
      toggle: (c, f) => (f === undefined ? (classSet.has(c) ? (classSet.delete(c), false) : (classSet.add(c), true)) : (f ? classSet.add(c) : classSet.delete(c), Boolean(f))),
      contains: (c) => classSet.has(c),
    },
    setAttribute() {},
    removeAttribute() {},
    getAttribute: () => null,
    matches: () => false,
    focus() {},
    pause() { this.paused = true; },
    closest: () => null,
    addEventListener(ev, fn) {
      (listeners.get(ev) || listeners.set(ev, []).get(ev)).push(fn);
    },
    removeEventListener(ev, fn) {
      const arr = listeners.get(ev);
      if (!arr) return;
      const idx = arr.indexOf(fn);
      if (idx >= 0) arr.splice(idx, 1);
    },
    emit(ev, payload = {}) {
      for (const fn of (listeners.get(ev) || []).slice()) fn(payload);
    },
    appendChild(child) {
      children.push(child);
      return child;
    },
    append(...nodes) {
      for (const n of nodes) children.push(n);
    },
    insertBefore(child) {
      children.push(child);
      return child;
    },
    replaceChildren(...nodes) {
      children.length = 0;
      for (const n of nodes) children.push(n);
    },
    querySelectorAll(sel) {
      const out = [];
      const walk = (node) => {
        for (const ch of node.children || []) {
          if (
            (sel === '.cfg-row' && ch.className === 'cfg-row') ||
            (sel === 'details.cfg-group' && ch.tagName === 'DETAILS') ||
            (sel === '.cfg-row-mod:not([hidden])' && String(ch.className || '').includes('cfg-row-mod') && !ch.hidden)
          ) {
            out.push(ch);
          }
          walk(ch);
        }
      };
      walk(this);
      return out;
    },
    querySelector(sel) {
      const walk = (node) => {
        for (const ch of node.children || []) {
          if (sel === '.cfg-row-status' && String(ch.className || '').includes('cfg-row-status')) return ch;
          if (sel === '.cfg-row-mod' && String(ch.className || '').includes('cfg-row-mod')) return ch;
          if (sel === '.cfg-group-changed' && String(ch.className || '').includes('cfg-group-changed')) return ch;
          const nested = walk(ch);
          if (nested) return nested;
        }
        return null;
      };
      return walk(this);
    },
  };
  return el;
}

/* ── 1. P0-1: VPN dirty-form eviction lease + subtab restore ─────────── */
async function testVpnDirtyLeaseAndSubtabRestore() {
  const leaseEvents = [];
  const reportedRoutes = [];
  const storage = new Map();
  const docListeners = new Map();
  const elems = Object.create(null);
  const getEl = (id) => (elems[id] || (elems[id] = makeSimpleEl(id)));
  elems['vpn-rule-input'] = makeSimpleEl('vpn-rule-input', 'input');
  elems['vpn-rule-add'] = makeSimpleEl('vpn-rule-add', 'button');
  elems['vpn-transit-mode'] = makeSimpleEl('vpn-transit-mode', 'select');
  elems['vpn-transit-save'] = makeSimpleEl('vpn-transit-save', 'button');

  let currentQueryStr = '';
  const doc = {
    readyState: 'complete',
    hidden: false,
    visibilityState: 'visible',
    getElementById: getEl,
    createElement: (tag) => makeSimpleEl('dyn-' + tag, tag),
    querySelectorAll: () => [],
    querySelector: () => null,
    addEventListener(ev, fn) {
      (docListeners.get(ev) || docListeners.set(ev, []).get(ev)).push(fn);
    },
    dispatchEvent(ev) {
      for (const fn of docListeners.get(ev.type) || []) fn(ev);
    },
  };
  const realm = {
    document: doc,
    console,
    setTimeout: () => 1,
    clearTimeout() {},
    localStorage: {
      getItem: (k) => (storage.has(k) ? storage.get(k) : null),
      setItem: (k, v) => storage.set(k, String(v)),
      removeItem: (k) => storage.delete(k),
    },
    CustomEvent: class CustomEvent { constructor(t, i) { this.type = t; this.detail = i && i.detail; } },
    window: {
      MeshHarbor: {
        $: getEl,
        show: (el) => { if (el) el.hidden = false; },
        hide: (el) => { if (el) el.hidden = true; },
        on() {},
        get: (k) => (k === 'authEpoch' ? 1 : k === 'status' ? { enrolled: true, personal_enrolled: true } : null),
        appMode: () => 'signedIn',
        isPersonalSignedIn: () => true,
        isInvitedOnly: () => false,
        currentView: () => 'vpn',
        currentQuery: () => new URLSearchParams(currentQueryStr),
        navigate() {},
        fmtBytes: () => '0 B',
        setLifecycleLease: (kind, active) => leaseEvents.push({ kind, active }),
        reportRoute: (r) => reportedRoutes.push(r),
        invoke: async (cmd) => {
          if (cmd === 'cmd_vpn_topology') return { is_admin: true, nodes: [], available_templates: [] };
          if (cmd === 'cmd_vpn_status') {
            return {
              running: true,
              gateway_mode: 'proxy',
              route_mode: 'rule',
              apply_state: 'applied',
              listen_addr: '127.0.0.1:7890',
              template_preset: 'none',
              custom_rules: [],
              groups: [],
              active_paths: [],
            };
          }
          if (cmd === 'cmd_vpn_profile_save') return { revision: 2 };
          if (cmd === 'cmd_vpn_apply') {
            return {
              running: true,
              gateway_mode: 'proxy',
              route_mode: 'rule',
              apply_state: 'applied',
              listen_addr: '127.0.0.1:7890',
              template_preset: 'none',
              custom_rules: ['DOMAIN,example.com,DIRECT'],
              groups: [],
              active_paths: [],
            };
          }
          if (cmd === 'cmd_vpn_admin_transit_upsert') return { policies: [] };
          return {};
        },
      },
    },
  };
  realm.window.document = doc;
  realm.window.localStorage = realm.localStorage;
  realm.globalThis = realm;
  const ctx = vm.createContext(realm);
  vm.runInContext(fs.readFileSync(path.join(frontDir, 'vpn.js'), 'utf8'), ctx);

  await realm.window.MeshHarborVpn.refreshLive(true);
  await flushMicrotasks();

  // Switch to Rules subtab -> persisted via reportRoute + localStorage.
  realm.window.MeshHarborVpn.switchTab('rules');
  assert.ok(reportedRoutes.includes('/vpn?tab=rules'), 'switching VPN tab must report /vpn?tab=rules');

  // Add a custom rule -> draft becomes dirty -> acquires vpn_draft_dirty lease!
  elems['vpn-rule-input'].value = 'DOMAIN,example.com,DIRECT';
  elems['vpn-rule-add'].emit('click');
  assert.equal(realm.window.MeshHarborVpn.hasDirtyDrafts(), true);
  assert.equal(leaseEvents[leaseEvents.length - 1].kind, 'vpn_draft_dirty');
  assert.equal(leaseEvents[leaseEvents.length - 1].active, true);

  // Confirmed save releases vpn_draft_dirty lease!
  await realm.window.MeshHarborVpn.saveLocalSettings();
  await flushMicrotasks();
  assert.equal(realm.window.MeshHarborVpn.hasDirtyDrafts(), false);
  assert.equal(leaseEvents[leaseEvents.length - 1].kind, 'vpn_draft_dirty');
  assert.equal(leaseEvents[leaseEvents.length - 1].active, false);

  // Transit form draft dirty acquires vpn_draft_dirty, and saving releases it!
  elems['vpn-transit-mode'].value = 'pin_chain';
  elems['vpn-transit-mode'].emit('change');
  assert.equal(realm.window.MeshHarborVpn.hasDirtyDrafts(), true);
  assert.equal(leaseEvents[leaseEvents.length - 1].active, true);

  elems['vpn-transit-save'].emit('click');
  await flushMicrotasks();
  assert.equal(realm.window.MeshHarborVpn.hasDirtyDrafts(), false);
  assert.equal(leaseEvents[leaseEvents.length - 1].active, false);

  // Simulate Tier 2 recreation into a fresh JS document with route query `?tab=rules`.
  currentQueryStr = 'tab=rules';
  const ctx2 = vm.createContext(realm);
  vm.runInContext(fs.readFileSync(path.join(frontDir, 'vpn.js'), 'utf8'), ctx2);
  assert.equal(realm.window.MeshHarborVpn.getState().tab, 'rules', 'VPN subtab must restore after recreation');

  // Switch to Admin 6th tab + Templates subtab -> reports `/vpn?tab=admin&admin=templates`!
  await realm.window.MeshHarborVpn.refreshLive(true);
  await flushMicrotasks();
  realm.window.MeshHarborVpn.switchTab('admin');
  realm.window.MeshHarborVpn.switchAdminSubTab('templates');
  assert.ok(
    reportedRoutes.includes('/vpn?tab=admin&admin=templates'),
    'switching Admin Templates subtab must report /vpn?tab=admin&admin=templates',
  );

  // Tier 2 recreation with `?tab=admin&admin=templates` restores pending admin tab, and
  // if topology resolves as non-admin, auto-switches cleanly back to `home`!
  currentQueryStr = 'tab=admin&admin=templates';
  const origInvoke = realm.window.MeshHarbor.invoke;
  realm.window.MeshHarbor.invoke = async (cmd) => {
    if (cmd === 'cmd_vpn_topology') return { is_admin: false, nodes: [], available_templates: [] };
    return origInvoke(cmd);
  };
  const ctx3 = vm.createContext(realm);
  vm.runInContext(fs.readFileSync(path.join(frontDir, 'vpn.js'), 'utf8'), ctx3);
  assert.equal(realm.window.MeshHarborVpn.getState().adminSubTab, 'templates');
  await realm.window.MeshHarborVpn.refreshLive(true);
  await flushMicrotasks();
  assert.equal(
    realm.window.MeshHarborVpn.getState().tab,
    'home',
    'Non-admin topology after recreation on ?tab=admin must auto-revert cleanly to home',
  );
}

/* ── 2. P0-1 + P1-12: Settings dirty lease + draft-preserving reconcile ─ */
async function testSettingsDirtyLeaseAndReconcile() {
  const leaseEvents = [];
  const docListeners = new Map();
  const elems = Object.create(null);
  const getEl = (id) => (elems[id] || (elems[id] = makeSimpleEl(id)));
  elems['cfg-rows'] = makeSimpleEl('cfg-rows');

  let serverRecordDir = '/old/recordings';
  let failNextSet = true;
  const doc = {
    hidden: false,
    visibilityState: 'visible',
    getElementById: getEl,
    createElement: (tag) => makeSimpleEl('dyn-' + tag, tag),
    querySelectorAll: () => [],
    querySelector: () => null,
    addEventListener(ev, fn) {
      (docListeners.get(ev) || docListeners.set(ev, []).get(ev)).push(fn);
    },
    dispatchEvent(ev) {
      for (const fn of docListeners.get(ev.type) || []) fn(ev);
    },
  };
  const realm = {
    document: doc,
    console,
    setTimeout: () => 1,
    clearTimeout() {},
    CustomEvent: class CustomEvent { constructor(t, i) { this.type = t; this.detail = i && i.detail; } },
    window: {
      MeshHarbor: {
        $: getEl,
        show: (el) => { if (el) el.hidden = false; },
        hide: (el) => { if (el) el.hidden = true; },
        setText: (id, txt) => { getEl(id).textContent = txt; },
        on() {},
        get: (k) => (k === 'authEpoch' ? 1 : k === 'status' ? { enrolled: true, personal_enrolled: true } : null),
        appMode: () => 'signedIn',
        isPersonalSignedIn: () => true,
        currentView: () => 'settings',
        navigate() {},
        refreshStatus() {},
        setLifecycleLease: (kind, active) => leaseEvents.push({ kind, active }),
        invoke: async (cmd, args) => {
          if (cmd === 'cmd_config_entries') {
            return [
              { key: 'record_dir', kind: 'string', value: serverRecordDir, description: 'Recording dir' },
              { key: 'custom_json', kind: 'json', value: '{"a":1}', description: 'JSON config' },
            ];
          }
          if (cmd === 'cmd_config_set') {
            if (failNextSet) {
              failNextSet = false;
              throw new Error('disk full');
            }
            return { key: args.key, kind: args.key === 'custom_json' ? 'json' : 'string', value: args.value, restart_required: false };
          }
          return {};
        },
      },
    },
  };
  realm.window.document = doc;
  realm.globalThis = realm;
  const ctx = vm.createContext(realm);
  vm.runInContext(fs.readFileSync(path.join(frontDir, 'settings.js'), 'utf8'), ctx);
  doc.dispatchEvent({ type: 'DOMContentLoaded' });
  doc.dispatchEvent(new realm.CustomEvent('meshharbor:view', { detail: 'settings' }));
  await flushMicrotasks();

  const findRowControls = (key) => {
    const row = elems['cfg-rows'].children.find((r) => r.dataset && r.dataset.key === key);
    const controls = row.children[2];
    const inputOrWrap = controls.children[0];
    const field = inputOrWrap.tagName === 'DIV' ? inputOrWrap.children[0] : inputOrWrap;
    const saveBtn = controls.children[1];
    return { field, saveBtn };
  };

  const jsonCtl = findRowControls('custom_json');
  jsonCtl.field.value = '{"a": 999}';
  jsonCtl.field.emit('input');
  assert.equal(leaseEvents[leaseEvents.length - 1].kind, 'settings_draft_dirty');
  assert.equal(leaseEvents[leaseEvents.length - 1].active, true, 'editing Settings JSON must acquire settings_draft_dirty');

  // Failed save MUST keep settings_draft_dirty lease held!
  jsonCtl.saveBtn.emit('click');
  await flushMicrotasks();
  assert.equal(leaseEvents[leaseEvents.length - 1].active, true, 'failed Settings save must NOT release lease');

  // P1-12: daemon config change (e.g. Recordings changed record_dir) reloads Settings
  // while preserving unsaved custom_json draft!
  serverRecordDir = '/new/recordings';
  doc.dispatchEvent(new realm.CustomEvent('meshharbor:config-changed', { detail: { key: 'record_dir' } }));
  await flushMicrotasks();
  assert.equal(findRowControls('record_dir').field.value, '/new/recordings', 'reconciled record_dir must update');
  assert.equal(findRowControls('custom_json').field.value, '{"a": 999}', 'unsaved custom_json draft must be preserved');

  // Confirmed save releases settings_draft_dirty!
  findRowControls('custom_json').saveBtn.emit('click');
  await flushMicrotasks();
  assert.equal(leaseEvents[leaseEvents.length - 1].kind, 'settings_draft_dirty');
  assert.equal(leaseEvents[leaseEvents.length - 1].active, false, 'confirmed save must release settings_draft_dirty');
}

/* ── 3. P0-2 + P0-3 + P1-6: Editor save serialization, Back block, openGen ─ */
async function testEditorSerializationBackBlockAndOpenGen() {
  const leaseEvents = [];
  const elems = Object.create(null);
  const getEl = (id) => (elems[id] || (elems[id] = makeSimpleEl(id)));
  elems['ed-speed'] = Object.assign(makeSimpleEl('ed-speed', 'input'), { value: '2' });

  const inFlightSaves = [];
  let maxConcurrentSaves = 0;
  let currentConcurrent = 0;
  let persistedLists = [];
  let failSaves = false;

  const doc = {
    readyState: 'complete',
    hidden: false,
    getElementById: getEl,
    createElement: (tag) => makeSimpleEl('dyn-' + tag, tag),
    addEventListener() {},
    dispatchEvent() {},
  };
  const realm = {
    document: doc,
    console,
    setTimeout: () => 1,
    clearTimeout() {},
    CustomEvent: class CustomEvent { constructor(t) { this.type = t; } },
    window: {
      MeshHarbor: {
        $: getEl,
        show: (el) => { if (el) el.hidden = false; },
        hide: (el) => { if (el) el.hidden = true; },
        setText: (id, txt) => { getEl(id).textContent = txt; },
        fmtBytes: () => '1 MiB',
        setLifecycleLease: (kind, active) => leaseEvents.push({ kind, active }),
        invoke: (cmd, args) => {
          if (cmd === 'cmd_media_probe') return Promise.resolve({ ev: 'probe', editable: true, duration_ms: 10000, audio: true });
          if (cmd === 'cmd_edit_load') return Promise.resolve(null);
          if (cmd === 'cmd_export_status') return Promise.resolve({ running: false });
          if (cmd === 'cmd_edit_save') {
            currentConcurrent += 1;
            if (currentConcurrent > maxConcurrentSaves) maxConcurrentSaves = currentConcurrent;
            return new Promise((resolve, reject) => {
              inFlightSaves.push({
                args,
                finish: () => {
                  currentConcurrent -= 1;
                  if (failSaves) {
                    reject(new Error('daemon unavailable'));
                  } else {
                    persistedLists.push(args.list);
                    resolve();
                  }
                },
              });
            });
          }
          return Promise.resolve(null);
        },
      },
    },
  };
  realm.window.document = doc;
  realm.globalThis = realm;
  const ctx = vm.createContext(realm);
  vm.runInContext(fs.readFileSync(path.join(frontDir, 'editor.js'), 'utf8'), ctx);

  // P0-2: Two edits -> Save 1 starts, Edit 2 happens while Save 1 in flight -> strictly serialized!
  await realm.window.MeshHarborEditor.open('clip.mp4');
  elems['ed-cut'].emit('click'); // edit rev 1 (cut)
  const pSave1 = realm.window.MeshHarborEditor.save();
  assert.equal(inFlightSaves.length, 1, 'Save 1 must be in flight');

  // Edit 2 (speed) while Save 1 is STILL in flight -> queues coalesced snapshot, NO concurrent IPC!
  elems['ed-speed-apply'].emit('click'); // edit rev 2 (speed)
  const pSave2 = realm.window.MeshHarborEditor.save();
  assert.equal(inFlightSaves.length, 1, 'Must serialize: at most 1 cmd_edit_save in flight');
  assert.equal(maxConcurrentSaves, 1);

  // Complete Save 1 -> editor stays dirty because rev 2 is still pending, then Save 2 starts!
  inFlightSaves.shift().finish();
  await flushMicrotasks();
  assert.equal(realm.window.MeshHarborEditor.isDirty(), true, 'dirty lease must remain held until rev 2 commits');
  assert.equal(inFlightSaves.length, 1, 'coalesced Save 2 must now run');

  // Complete Save 2 -> last persisted content MUST be speed (rev 2), never reverted to cut (rev 1)!
  inFlightSaves.shift().finish();
  const [ok1, ok2] = await Promise.all([pSave1, pSave2]);
  assert.equal(ok1, true);
  assert.equal(ok2, true);
  assert.equal(maxConcurrentSaves, 1, 'saves must never overlap concurrently');
  assert.equal(persistedLists.length, 2);
  assert.equal(persistedLists[1].segments[0].action, 'speed', 'final persisted file must contain newest edit');
  assert.equal(realm.window.MeshHarborEditor.isDirty(), false);

  // P0-3: Final save fails on Back -> Back MUST be blocked, edits kept, error shown, lease held!
  failSaves = true;
  elems['ed-cut'].emit('click'); // edit rev 3
  const closeP = realm.window.MeshHarborEditor.close();
  assert.equal(inFlightSaves.length, 1);
  inFlightSaves.shift().finish();
  const closed = await closeP;
  assert.equal(closed, false, 'Back must block when final save fails');
  assert.notEqual(realm.window.MeshHarborEditor.state(), null, 'edits must NOT be discarded');
  assert.equal(realm.window.MeshHarborEditor.isDirty(), true, 'editor_dirty must remain held');
  assert.equal(elems['ed-save-error'].hidden, false, 'save error must remain visible');

  // P1-6: Stale save from prior openGen completing after forced reopen of same recording MUST NOT corrupt revisions!
  failSaves = false;
  const staleSave = realm.window.MeshHarborEditor.save();
  assert.equal(inFlightSaves.length, 1);
  await realm.window.MeshHarborEditor.open('clip.mp4', { force: true });
  assert.equal(realm.window.MeshHarborEditor.revisions().editRevision, 0);
  assert.equal(realm.window.MeshHarborEditor.revisions().savedRevision, 0);
  inFlightSaves.shift().finish();
  await staleSave;
  await flushMicrotasks();
  assert.equal(realm.window.MeshHarborEditor.revisions().savedRevision, 0, 'stale completion must NOT bump savedRevision');
  assert.equal(realm.window.MeshHarborEditor.isDirty(), false, 'reopened clean editor must stay clean');
}

/* ── 4. P1-3: Recording error queued during booting ──────────────────── */
async function testRecordingErrorQueuedDuringBooting() {
  const listeners = {};
  const elems = Object.create(null);
  const getEl = (id) => (elems[id] || (elems[id] = makeSimpleEl(id)));
  elems['rec-error'] = Object.assign(makeSimpleEl('rec-error'), { hidden: true });
  let mode = 'booting';

  const doc = {
    readyState: 'complete',
    hidden: false,
    visibilityState: 'visible',
    getElementById: getEl,
    addEventListener() {},
    dispatchEvent() {},
  };
  const realm = {
    document: doc,
    console,
    setTimeout: () => 1,
    clearTimeout() {},
    CustomEvent: class CustomEvent { constructor(t, i) { this.type = t; this.detail = i && i.detail; } },
    window: {
      MeshHarbor: {
        $: getEl,
        show: (el) => { if (el) el.hidden = false; },
        hide: (el) => { if (el) el.hidden = true; },
        setText: (id, txt) => { getEl(id).textContent = txt; },
        fmtBytes: () => '0 B',
        appMode: () => mode,
        isPersonalSignedIn: () => mode === 'signedIn',
        get: (k) => (k === 'authEpoch' ? 1 : null),
        on: (k, fn) => { (listeners[k] = listeners[k] || []).push(fn); },
        invoke: async () => ({ state: { active: false, available: true }, listing: { dir: '/tmp', files: [] } }),
      },
    },
  };
  realm.window.document = doc;
  realm.globalThis = realm;
  const ctx = vm.createContext(realm);
  vm.runInContext(fs.readFileSync(path.join(frontDir, 'recordings.js'), 'utf8'), ctx);

  // Error arrives while appMode === 'booting' -> queued, NOT dropped!
  realm.window.MeshHarborRecordings.showError('No video encoder available');
  assert.equal(elems['rec-error'].hidden, true, 'must wait while booting');

  // Auth resolves to signedIn -> queued recording error is displayed!
  mode = 'signedIn';
  for (const fn of listeners.auth || []) fn();
  await flushMicrotasks();
  assert.equal(elems['rec-error'].hidden, false, 'queued recording error must display once signedIn');
  assert.match(elems['rec-error'].textContent, /No video encoder available/);
}

/* ── 5. P1-5: Consent JS lease released on hide + stale poll rejected ── */
async function testConsentLeaseReleasedOnHide() {
  const leaseEvents = [];
  const docListeners = new Map();
  const elems = Object.create(null);
  const getEl = (id) => (elems[id] || (elems[id] = makeSimpleEl(id)));
  let resolveConsentPoll = null;
  let pendingResponse = [{ session_id: 's1', kind: 'rc', controller_name: 'Alice', permissions: 'VIEW' }];

  const doc = {
    hidden: false,
    visibilityState: 'visible',
    activeElement: null,
    body: { appendChild(el) { elems[el.id] = el; } },
    contains: () => false,
    getElementById: getEl,
    createElement: (tag) => makeSimpleEl('dyn-' + tag, tag),
    addEventListener(ev, fn) {
      (docListeners.get(ev) || docListeners.set(ev, []).get(ev)).push(fn);
    },
    dispatch(ev) {
      for (const fn of docListeners.get(ev) || []) fn({});
    },
  };
  const realm = {
    document: doc,
    console,
    HTMLElement: function HTMLElement() {},
    setInterval: () => 1,
    clearInterval() {},
    window: {
      MeshHarbor: {
        on() {},
        get: (k) => (k === 'authEpoch' ? 1 : null),
        appMode: () => 'signedIn',
        setLifecycleLease: (kind, active) => leaseEvents.push({ kind, active }),
      },
      __TAURI__: {
        core: {
          invoke: (cmd) => {
            if (cmd === 'cmd_get_pending_consents') {
              return new Promise((res) => { resolveConsentPoll = () => res(pendingResponse); });
            }
            return Promise.resolve();
          },
        },
      },
    },
  };
  realm.window.document = doc;
  realm.globalThis = realm;
  const ctx = vm.createContext(realm);
  vm.runInContext(fs.readFileSync(path.join(frontDir, 'consent.js'), 'utf8'), ctx);

  // Initial poll returns pending prompt -> acquires consent_fallback lease!
  resolveConsentPoll();
  await flushMicrotasks();
  assert.equal(leaseEvents[leaseEvents.length - 1].kind, 'consent_fallback');
  assert.equal(leaseEvents[leaseEvents.length - 1].active, true);

  // Start another poll, then hide window BEFORE it resolves!
  doc.dispatch('visibilitychange'); // still visible? No, set hidden = true first:
  doc.hidden = true;
  doc.visibilityState = 'hidden';
  doc.dispatch('visibilitychange');
  assert.equal(leaseEvents[leaseEvents.length - 1].kind, 'consent_fallback');
  assert.equal(leaseEvents[leaseEvents.length - 1].active, false, 'hiding must immediately release JS consent lease');

  // Reopen with resolved consent (empty list) -> lease stays false!
  pendingResponse = [];
  doc.hidden = false;
  doc.visibilityState = 'visible';
  doc.dispatch('visibilitychange');
  resolveConsentPoll();
  await flushMicrotasks();
  assert.equal(leaseEvents[leaseEvents.length - 1].active, false, 'resolved consent on resume keeps lease released');
}

/* ── 6. P1-8 + P1-9: NetworkMap late context-loss & Devices map pagination ─ */
async function testMapTeardownContextLossAndPaginationSafety() {
  // P1-8: detach webglcontextlost before map.remove() + guard late delivery + reset stage visibility
  const canvasListeners = new Map();
  let removedListenerCount = 0;
  let latestContextLostCb = null;
  class MockMap {
    on() {}
    getCanvas() {
      return {
        style: {},
        addEventListener(ev, fn) {
          latestContextLostCb = fn;
          (canvasListeners.get(ev) || canvasListeners.set(ev, []).get(ev)).push(fn);
        },
        removeEventListener(ev, fn) {
          const arr = canvasListeners.get(ev) || [];
          const i = arr.indexOf(fn);
          if (i >= 0) {
            arr.splice(i, 1);
            removedListenerCount += 1;
          }
        },
      };
    }
    getSource() { return null; }
    getCenter() { return { lng: 0, lat: 0 }; }
    getZoom() { return 2; }
    jumpTo() {}
    resize() {}
    remove() {
      // Simulate MapLibre synchronously firing webglcontextlost during remove()!
      for (const fn of (canvasListeners.get('webglcontextlost') || []).slice()) fn({ preventDefault() {} });
    }
  }
  const doc = {
    hidden: false,
    visibilityState: 'visible',
    documentElement: { classList: { contains: () => false }, dataset: {} },
    body: { dataset: {} },
    createElement: () => ({
      style: {},
      classList: { toggle() {}, add() {}, remove() {} },
      setAttribute() {},
      appendChild() {},
      getContext: (k) => (k === 'webgl2' ? { getExtension: () => ({ loseContext() {} }) } : {}),
    }),
    createElementNS: () => ({ setAttribute() {}, append() {}, appendChild() {}, style: {} }),
    addEventListener() {},
    removeEventListener() {},
  };
  const realm = {
    document: doc,
    console,
    WebGL2RenderingContext: function WebGL2RenderingContext() {},
    setTimeout: () => 1,
    clearTimeout() {},
    window: {
      devicePixelRatio: 1,
      matchMedia: () => ({ matches: false, addEventListener() {} }),
      MeshHarbor: {},
      maplibregl: { Map: MockMap, addProtocol() {}, setWorkerUrl() {} },
      pmtiles: { Protocol: class { constructor() { this.tile = () => {}; } add() {} }, PMTiles: class {} },
    },
  };
  realm.window.document = doc;
  realm.globalThis = realm;
  vm.runInContext(fs.readFileSync(path.join(frontDir, 'network-map.js'), 'utf8'), vm.createContext(realm));

  const stage = { clientWidth: 640, clientHeight: 400, classList: { toggle() {} }, hidden: true };
  const fallback = { hidden: false, replaceChildren() {}, appendChild() {} };
  const ctrl1 = realm.window.MeshHarbor.NetworkMap.create({
    stage,
    canvas: { addEventListener() {}, removeEventListener() {} },
    fallback,
    invoke: async () => ({}),
  });
  ctrl1.setActive(true);
  assert.equal(stage.hidden, false, 'initMap must explicitly reset stage.hidden = false');
  assert.equal(fallback.hidden, true, 'initMap must explicitly reset fallback.hidden = true');
  const staleListener = latestContextLostCb;

  ctrl1.destroy();
  assert.equal(removedListenerCount, 1, 'destroy() must detach webglcontextlost before map.remove()');

  // Create replacement map, then fire the OLD destroyed map's context-loss callback!
  const ctrl2 = realm.window.MeshHarbor.NetworkMap.create({
    stage,
    canvas: { addEventListener() {}, removeEventListener() {} },
    fallback,
    invoke: async () => ({}),
  });
  ctrl2.setActive(true);
  staleListener({ preventDefault() {} });
  assert.equal(stage.hidden, false, 'late context-loss from destroyed map must NEVER hide replacement stage');
  assert.equal(fallback.hidden, true, 'late context-loss from destroyed map must NEVER show fallback');
  ctrl2.destroy();

  // P1-9: In-flight refreshMapDevices() resolving after teardown/reconstruction must NOT throw or update wrong map!
  const mapCalls = [];
  let pendingMapFetch = null;
  const doc2Listeners = new Map();
  const byId = Object.create(null);
  const getEl = (id) => (byId[id] || (byId[id] = makeSimpleEl(id)));
  const doc2 = {
    hidden: false,
    visibilityState: 'visible',
    activeElement: null,
    documentElement: { dataset: {}, classList: { toggle() {}, contains: () => false } },
    body: { dataset: {} },
    getElementById: getEl,
    querySelector: () => null,
    querySelectorAll: () => [],
    createElement: (tag) => makeSimpleEl('dyn-' + tag, tag),
    addEventListener(ev, fn) { (doc2Listeners.get(ev) || doc2Listeners.set(ev, []).get(ev)).push(fn); },
    dispatch(ev, detail) { for (const fn of doc2Listeners.get(ev) || []) fn(detail || {}); },
  };
  let mapIdx = 0;
  const dvState = { available: true, status: { connected: true, orgs: [{ label: 'primary', primary: true }] }, peers: [] };
  const realm2 = {
    document: doc2,
    console,
    CustomEvent: class CustomEvent { constructor(t, i) { this.type = t; this.detail = i && i.detail; } },
    setTimeout: () => 1,
    clearTimeout() {},
    requestAnimationFrame: (fn) => fn(),
    matchMedia: () => ({ matches: false, addEventListener() {} }),
    MeshHarbor: {
      $: getEl,
      show: (el) => { if (el) el.hidden = false; },
      hide: (el) => { if (el) el.hidden = true; },
      setText() {},
      on() {},
      get: (k) => (k === 'deviceView' ? dvState : k === 'authEpoch' ? 1 : k === 'status' ? { enrolled: true, personal_enrolled: true } : null),
      isPersonalSignedIn: () => true,
      isInvitedOnly: () => false,
      appMode: () => 'signedIn',
      currentView: () => 'devices',
      navigate() {},
      invoke: (cmd, args) => {
        if (cmd === 'cmd_devices' && args.perPage === 100) {
          return new Promise((res) => { pendingMapFetch = res; });
        }
        if (cmd === 'cmd_devices') {
          return Promise.resolve({ items: [{ id: 'd1', name: 'one' }], total: 123, page: 1, per_page: 25 });
        }
        return Promise.resolve({ enabled: true, nodes: [], edges: [] });
      },
      Grid: { create: () => ({ render() {}, patchLive() {}, relayout() {}, setStorageKey() {}, openMenu() {}, reset() {}, customized: () => false, visibleCount: () => 5, totalCount: () => 5 }) },
      Mesh: { create: () => ({ render() {}, rerender() {} }) },
      NetworkMap: {
        create: () => {
          const id = ++mapIdx;
          return {
            setActive() {},
            setDevices(rows) { mapCalls.push({ id, len: rows.length }); },
            setLiveContext() {},
            setMesh() {},
            setLang() {},
            resetOrg() {},
            destroy() {},
          };
        },
      },
    },
  };
  realm2.window = realm2;
  realm2.globalThis = realm2;
  vm.runInContext(fs.readFileSync(path.join(frontDir, 'devices.js'), 'utf8'), vm.createContext(realm2));
  doc2.dispatch('DOMContentLoaded');
  doc2.dispatch('meshharbor:view', { detail: 'devices' });
  await flushMicrotasks();
  assert.ok(pendingMapFetch, '100-row map pagination should be in flight');

  // Hide -> destroys map #1 -> resolve stale pagination -> MUST NOT throw!
  doc2.hidden = true;
  doc2.visibilityState = 'hidden';
  doc2.dispatch('visibilitychange');
  // Reopen -> creates map #2, then resolve stale map #1 pagination -> MUST NOT write 99 stale rows into map #2!
  doc2.hidden = false;
  doc2.visibilityState = 'visible';
  const staleResolve = pendingMapFetch;
  pendingMapFetch = null;
  doc2.dispatch('visibilitychange');
  const callsBeforeStale = mapCalls.length;
  staleResolve({ items: Array.from({ length: 99 }, (_, i) => ({ id: 'stale-' + i })) });
  await flushMicrotasks();
  assert.equal(mapCalls.length, callsBeforeStale, 'stale pagination response must NOT update replacement map');
}

/* ── 7. P1-11 + P1-12 + P1-28: pollStatus order, hidden daemon-events, docGen ─ */
async function testPollStatusOrderDaemonEventsAndDocGen() {
  const docListeners = new Map();
  const tauriListeners = new Map();
  const sentLeases = [];
  const sentReady = [];
  const dispatchedDaemonEvents = [];
  const statusResolvers = [];
  const elems = Object.create(null);
  const getEl = (id) => (elems[id] || (elems[id] = makeSimpleEl(id)));
  const sessMap = new Map();

  const doc = {
    hidden: false,
    visibilityState: 'visible',
    documentElement: { classList: { toggle() {}, contains: () => false }, dataset: {} },
    body: { dataset: {} },
    getElementById: (id) => (id === 'brand-version' ? getEl(id) : null),
    querySelectorAll: () => [],
    querySelector: () => null,
    addEventListener(ev, fn) { (docListeners.get(ev) || docListeners.set(ev, []).get(ev)).push(fn); },
    dispatchEvent(ev) {
      if (ev && ev.type === 'meshharbor:daemon-events') dispatchedDaemonEvents.push(ev.detail);
      for (const fn of docListeners.get(ev.type) || []) fn(ev);
    },
  };
  const makeRealm = () => {
    const r = {
      document: doc,
      console,
      setTimeout: () => 1,
      clearTimeout() {},
      setInterval: () => 1,
      clearInterval() {},
      CustomEvent: class CustomEvent { constructor(t, i) { this.type = t; this.detail = i && i.detail; } },
      Event: class Event { constructor(t) { this.type = t; } },
      window: {
        __MH_MAIN_INSTANCE_ID__: 7,
        location: { hash: '#/overview' },
        sessionStorage: {
          getItem: (k) => (sessMap.has(k) ? sessMap.get(k) : null),
          setItem: (k, v) => sessMap.set(k, String(v)),
        },
        addEventListener() {},
        matchMedia: () => ({ matches: false, addEventListener() {} }),
        __TAURI__: {
          core: {
            invoke: (cmd, args) => {
              if (cmd === 'cmd_set_lifecycle_lease') { sentLeases.push(args); return Promise.resolve(); }
              if (cmd === 'cmd_window_ready') { sentReady.push(args); return Promise.resolve({}); }
              if (cmd === 'cmd_account_state') {
                return Promise.resolve({
                  revision: 1,
                  auth_epoch: 1,
                  signed_in: true,
                  state: 'signed_in',
                  status: { enrolled: true, personal_enrolled: true, agent_version: '7.0.0' },
                });
              }
              if (cmd === 'cmd_status') {
                return new Promise((res) => statusResolvers.push(res));
              }
              if (cmd === 'cmd_device_view') return Promise.resolve({ available: true, status: { connected: true }, peers: [], orgs: [] });
              if (cmd === 'cmd_ui_appearance_get') return Promise.resolve('system');
              return Promise.resolve({});
            },
          },
          event: {
            listen: async (name, fn) => {
              tauriListeners.set(name, fn);
              return () => {};
            },
          },
        },
      },
    };
    r.window.document = doc;
    r.globalThis = r;
    return r;
  };

  const realm1 = makeRealm();
  vm.runInContext(fs.readFileSync(path.join(frontDir, 'app.js'), 'utf8'), vm.createContext(realm1));
  doc.dispatchEvent({ type: 'DOMContentLoaded' });
  await flushMicrotasks(30);

  // P1-28: docGen sent in both cmd_window_ready and cmd_set_lifecycle_lease, incrementing across reloads!
  realm1.window.MeshHarbor.setLifecycleLease('editor_dirty', true);
  assert.equal(sentReady[0].docGen, 1);
  assert.equal(sentLeases[0].docGen, 1);

  const lease = realm1.window.MeshHarbor.setLifecycleLease;
  lease('login_interactive', true, 'management');
  lease('login_interactive', true);
  lease('login_interactive', false);
  assert.equal(sentLeases.at(-1).active, true, 'account sign-in cannot release an active management request');
  lease('login_interactive', false, 'management');
  assert.deepEqual(sentLeases.filter(e => e.kind === 'login_interactive').map(e => e.active), [true, false]);

  // P1-11: Two overlapping pollStatus calls — #2 resolves first with 8.0.0, #1 resolves later with 7.0.0!
  const p1 = realm1.window.MeshHarbor.refreshStatus();
  const p2 = realm1.window.MeshHarbor.refreshStatus();
  assert.equal(statusResolvers.length, 2);
  const [res1, res2] = statusResolvers.splice(0, 2);
  res2({ enrolled: true, personal_enrolled: true, agent_version: '8.0.0' });
  await p2;
  assert.equal(realm1.window.MeshHarbor.get('status').agent_version, '8.0.0');
  assert.equal(elems['brand-version'].textContent, 'v8');

  res1({ enrolled: true, personal_enrolled: true, agent_version: '7.0.0' });
  await p1;
  assert.equal(realm1.window.MeshHarbor.get('status').agent_version, '8.0.0', 'older slow pollStatus must NEVER regress newer status');
  assert.equal(elems['brand-version'].textContent, 'v8');

  // P1-12: daemon-events arriving while hidden accumulate and flush on warm-restore!
  doc.hidden = true;
  doc.visibilityState = 'hidden';
  doc.dispatchEvent({ type: 'visibilitychange' });
  dispatchedDaemonEvents.length = 0;
  tauriListeners.get('meshharbor:daemon-events')({ payload: { config: true, update: true, reconnected: false } });
  assert.equal(dispatchedDaemonEvents.length, 0, 'hidden document must buffer daemon-events without dispatching');

  doc.hidden = false;
  doc.visibilityState = 'visible';
  doc.dispatchEvent({ type: 'visibilitychange' });
  assert.equal(dispatchedDaemonEvents.length, 1, 'warm-restore must flush accumulated dirty domains');
  assert.equal(dispatchedDaemonEvents[0].config, true);
  assert.equal(dispatchedDaemonEvents[0].update, true);

  // Simulate in-place reload in the same WebView instance -> docGen strictly increments to 2!
  const realm2 = makeRealm();
  vm.runInContext(fs.readFileSync(path.join(frontDir, 'app.js'), 'utf8'), vm.createContext(realm2));
  assert.equal(realm2.window.MeshHarbor.documentGen(), 2, 'reloaded document must advance monotonic docGen');
}

async function main() {
  await testVpnDirtyLeaseAndSubtabRestore();
  await testSettingsDirtyLeaseAndReconcile();
  await testEditorSerializationBackBlockAndOpenGen();
  await testRecordingErrorQueuedDuringBooting();
  await testConsentLeaseReleasedOnHide();
  await testMapTeardownContextLossAndPaginationSafety();
  await testPollStatusOrderDaemonEventsAndDocGen();
  console.log('audit3-desktop-fixes: all 7 adversarial regression suites passed');
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
