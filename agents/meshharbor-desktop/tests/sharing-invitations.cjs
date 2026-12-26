// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const frontDir = path.resolve(__dirname, '../src/front');

class FakeEl {
  constructor(tag, id = '') {
    this.tagName = String(tag || 'div').toUpperCase();
    this.id = id;
    this.className = '';
    this.textContent = '';
    this.value = '';
    this.checked = false;
    this.disabled = false;
    this.hidden = false;
    this.style = {};
    this.children = [];
    this.listeners = Object.create(null);
  }
  get firstChild() { return this.children[0] || null; }
  appendChild(ch) { this.children.push(ch); return ch; }
  append(...kids) { for (const k of kids) this.children.push(k); }
  removeChild(ch) {
    const i = this.children.indexOf(ch);
    if (i >= 0) this.children.splice(i, 1);
    return ch;
  }
  addEventListener(ev, fn) { (this.listeners[ev] = this.listeners[ev] || []).push(fn); }
  dispatchEvent(ev) {
    for (const fn of this.listeners[ev.type] || []) fn(ev);
  }
  click() {
    if (this.disabled) return;
    this.dispatchEvent({ type: 'click', preventDefault() {}, stopPropagation() {} });
  }
}

function collectText(el) {
  if (!el) return '';
  if (typeof el.text === 'string') return el.text;
  let out = el.textContent || '';
  for (const ch of el.children || []) out += ' ' + collectText(ch);
  return out.trim();
}

async function flush() {
  for (let i = 0; i < 8; i += 1) await new Promise((r) => setImmediate(r));
}

(async () => {
  const html = fs.readFileSync(path.join(frontDir, 'index.html'), 'utf8');
  const accountJs = fs.readFileSync(path.join(frontDir, 'account.js'), 'utf8');

  // Static safety invariants: zero innerHTML/outerHTML/insertAdjacentHTML & zero Routes nav.
  assert.ok(!/innerHTML|outerHTML|insertAdjacentHTML/.test(accountJs), 'account.js must never use raw HTML sinks');
  assert.ok(!html.includes('data-view="tunnels"'), 'index.html must not contain removed Routes nav link');
  assert.ok(!html.includes('id="view-tunnels"'), 'index.html must not contain removed #view-tunnels section');

  const byId = new Map();
  const docEvents = Object.create(null);
  const listeners = Object.create(null);
  let authEpoch = 1;
  let identityKey = 'acct-alice';
  let signedIn = true;
  let nextInviteFeaturesResp = null;
  let nextLeaveHandler = null;
  const calls = [];

  for (const id of [
    'acc-refresh-btn', 'account-sent', 'account-received', 'acc-share-advanced-web', 'account-notice', 'account-error',
    'acc-received-count', 'acc-received-empty', 'acc-received-list',
    'acc-sent-count', 'acc-sent-empty', 'acc-sent-list',
    'acc-create-share-details',
    'acc-share-form', 'acc-share-device', 'acc-share-recipient', 'acc-share-view',
    'acc-share-control', 'acc-share-files', 'acc-share-duration', 'acc-share-submit', 'acc-share-form-msg',
    'acc-inv-count', 'acc-inv-empty', 'acc-inv-list',
    'acc-join-form', 'acc-join-code', 'acc-join-preview-btn', 'acc-join-preview-box', 'acc-join-msg',
  ]) {
    byId.set(id, new FakeEl('div', id));
  }
  byId.get('acc-share-view').checked = true;
  byId.get('acc-share-duration').value = '86400';

  const received = [
    {
      id: '65f0000000000000000000aa',
      device_id: '65f0000000000000000000b1',
      device_display_name: 'Alice MacBook',
      owner_username: 'alice',
      permissions: { desktop_view: true, desktop_control: true, files_read: false, files_write: false, ssh: false },
      expires_at_ms: Date.now() + 86400_000,
      revoked_at_ms: null,
      revision: 1,
    },
  ];
  const sent = [
    {
      id: '65f0000000000000000000cc',
      device_id: '65f0000000000000000000d1',
      device_display_name: 'My Workstation',
      recipient_username: 'bob',
      permissions: { desktop_view: true, desktop_control: false, files_read: true, files_write: true, ssh: false },
      expires_at_ms: Date.now() + 86400_000,
      revoked_at_ms: null,
      revision: 2,
    },
  ];
  const owned = [
    { id: '65f0000000000000000000d1', name: 'ws-01', display_name: 'My Workstation', status: 'online' },
  ];
  // Exact Rust `Invitations.grants` wire shape: Vec<(agent_id, GrantInfo)>
  let invites = [
    [
      '65f0000000000000000000f1',
      {
        invite_id: '65f0000000000000000000e1',
        inviter: 'alice@example.com',
        org: 'External Lab',
        access_until_ms: Date.now() + 86400_000,
        features: {
          desktop_view: true,
          desktop_control: true,
          clipboard: false,
          files: false,
          ssh: false,
          exec: false,
          network: false,
        },
        features_revision: 3,
        revocation_pending: false,
      },
    ],
  ];

  const sandbox = {
    Date, Math, Number, String, Boolean, Array, Object, Promise, parseInt, setImmediate, console,
    document: {
      getElementById: (id) => byId.get(id) || null,
      createElement: (tag) => new FakeEl(tag),
      createTextNode: (text) => ({ text }),
      addEventListener(ev, fn) { (docEvents[ev] = docEvents[ev] || []).push(fn); },
    },
    window: {},
  };
  sandbox.window = sandbox;
  sandbox.MeshHarbor = {
    $: (id) => byId.get(id) || null,
    get: (k) => {
      if (k === 'authEpoch') return authEpoch;
      if (k === 'identityKey') return identityKey;
      if (k === 'accountState') return { identity_key: identityKey, signed_in: signedIn, auth_epoch: authEpoch };
      return null;
    },
    appMode: () => (signedIn ? 'signedIn' : 'standby'),
    currentView: () => 'account',
    on: (k, cb) => { (listeners[k] = listeners[k] || []).push(cb); },
    invoke: async (cmd, payload) => {
      calls.push([cmd, payload]);
      switch (cmd) {
        case 'cmd_received_device_shares': return { items: received, total: received.length };
        case 'cmd_sent_device_shares': return { items: sent, total: sent.length };
        case 'cmd_owned_account_devices': return { items: owned, total: owned.length };
        case 'cmd_invitations': return { grants: invites };
        case 'cmd_open_shared_remote': return { surface: 'browser' };
        case 'cmd_create_device_share':
          sent.push({
            id: '65f0000000000000000000ee',
            device_id: payload.deviceId,
            device_display_name: 'My Workstation',
            recipient_username: payload.recipient,
            permissions: {
              desktop_view: payload.desktopView,
              desktop_control: payload.desktopControl,
              files_read: payload.files,
              files_write: payload.files,
              ssh: false,
            },
            expires_at_ms: Date.now() + 86400_000,
            revoked_at_ms: null,
            revision: 1,
          });
          return { ok: true };
        case 'cmd_revoke_device_share': {
          const item = sent.find((s) => s.id === payload.shareId);
          if (item) item.revoked_at_ms = Date.now();
          return { ok: true };
        }
        case 'cmd_join_preview':
          return {
            from: 'Bob (Partner Org)',
            inviter: 'bob@example.com',
            org: 'Partner Org',
            server: 'https://meshharbor.example',
            remaining: '2h',
            access_until_ms: Date.now() + 7200_000,
            features_supported: true,
            gpu_server: false,
            allow_role_count: 0,
            server_now_ms: Date.now(),
          };
        case 'cmd_join':
          invites.push([
            '65f0000000000000000000f2',
            {
              invite_id: '65f0000000000000000000e2',
              inviter: 'bob@example.com',
              org: 'Partner Org',
              access_until_ms: Date.now() + 7200_000,
              features: {
                desktop_view: true,
                desktop_control: true,
                clipboard: true,
                files: true,
                ssh: false,
                exec: false,
                network: false,
              },
              features_revision: 1,
              revocation_pending: false,
            },
          ]);
          return { ok: true };
        case 'cmd_invite_features':
          if (nextInviteFeaturesResp) {
            const r = nextInviteFeaturesResp;
            nextInviteFeaturesResp = null;
            return r;
          }
          return {
            invite_id: payload.inviteId,
            features: payload.features,
            features_revision: (payload.expectedRevision || 0) + 1,
            revocation_pending: false,
            enrollment_removed: false,
            cleanup_pending: false,
            restart_triggered: false,
            reload_pending: false,
            message: 'ok',
          };
        case 'cmd_leave':
          if (nextLeaveHandler) {
            const h = nextLeaveHandler;
            nextLeaveHandler = null;
            return await h(payload);
          }
          invites = invites.filter(([, g]) => g.invite_id !== payload.inviteId);
          return { ok: true, reload_pending: false, snapshot: { identity_key: identityKey } };
        default: return {};
      }
    },
  };

  vm.runInNewContext(accountJs, sandbox);

  // Trigger view entry
  for (const fn of docEvents['meshharbor:view'] || []) fn({ detail: { view: 'account' } });
  await flush();

  // Section A: received shares rendered + 1-click Connect works
  assert.equal(byId.get('acc-received-count').textContent, '1');
  assert.ok(collectText(byId.get('acc-received-list')).includes('Alice MacBook'));
  const recRow = byId.get('acc-received-list').children[0];
  const connectBtn = recRow.children[1].children.find((el) => el.tagName === 'BUTTON');
  assert.ok(connectBtn, 'received share must render Connect button');
  connectBtn.click();
  await flush();
  assert.ok(calls.some(([c, p]) => c === 'cmd_open_shared_remote' && p.shareId === '65f0000000000000000000aa'));

  // Section B: owned device select populated + create share works + revoke works
  assert.equal(byId.get('acc-share-device').children.length, 1);
  byId.get('acc-share-device').value = '65f0000000000000000000d1';
  byId.get('acc-share-recipient').value = 'carol@example.com';
  byId.get('acc-share-form').dispatchEvent({ type: 'submit', preventDefault() {} });
  await flush();
  assert.ok(calls.some(([c, p]) => c === 'cmd_create_device_share' && p.recipient === 'carol@example.com'));
  assert.equal(byId.get('acc-sent-count').textContent, '2');

  const sentRow = byId.get('acc-sent-list').children[0];
  const revokeBtn = sentRow.children[1].children.find((el) => el.tagName === 'BUTTON');
  assert.ok(revokeBtn, 'active sent share must render Revoke button');
  revokeBtn.click();
  await flush();
  assert.ok(
    calls.some(
      ([c, p]) =>
        c === 'cmd_revoke_device_share' &&
        p.shareId === '65f0000000000000000000cc' &&
        p.expectedRevision === 2,
    ),
  );

  // Section C: temporary invitation listed (exact Rust tuple shape) + polling preserves unfinished edits & open leave confirm (P1-C)
  assert.equal(byId.get('acc-inv-count').textContent, '1');
  assert.ok(collectText(byId.get('acc-inv-list')).includes('External Lab'));
  const invCard = byId.get('acc-inv-list').children[0];
  const invCheckRow = invCard.children[1];
  const viewCb = invCheckRow.children[0].children[0];
  assert.equal(viewCb.checked, true);
  viewCb.checked = false;
  const invActions = invCard.children[2].children;
  invActions[1].click(); // Open Leave confirmation
  assert.equal(invActions[2].hidden, false, 'Confirm leave button must be visible');
  // Simulate 10-second status poll returning unchanged grants -> DOM must NOT be rebuilt!
  for (const fn of listeners.status || []) fn({});
  await flush();
  assert.strictEqual(byId.get('acc-inv-list').children[0], invCard, 'Unchanged status poll must not rebuild invitation DOM');
  assert.equal(viewCb.checked, false, 'Unfinished permission edit must survive unchanged status poll');
  assert.equal(invActions[2].hidden, false, 'Open leave confirmation must survive unchanged status poll');
  invActions[3].click(); // Cancel leave
  viewCb.checked = true;

  assert.equal(invActions[0].disabled, false, 'Save permissions must be enabled for tuple grant with invite_id');
  // P1-D: cleanup_pending outcome persists warning + Retry button across refreshes
  nextInviteFeaturesResp = {
    invite_id: '65f0000000000000000000e1',
    features: 'desktop_view,desktop_control',
    features_revision: 3,
    revocation_pending: false,
    enrollment_removed: false,
    cleanup_pending: true,
    restart_triggered: false,
    reload_pending: false,
    message: 'Local cleanup pending — retry needed',
  };
  invActions[0].click(); // Save permissions -> triggers cleanup_pending
  await flush();
  assert.ok(
    calls.some(
      ([c, p]) =>
        c === 'cmd_invite_features' &&
        p.inviteId === '65f0000000000000000000e1' &&
        typeof p.features === 'string' &&
        p.features.includes('desktop_view') &&
        p.expectedRevision === 3,
    ),
    'cmd_invite_features must send exact Rust string features + expectedRevision',
  );
  assert.ok(
    collectText(byId.get('acc-inv-list')).includes('Local cleanup pending'),
    'cleanup_pending warning must be rendered and survive refresh',
  );
  // Retry succeeds cleanly and clears warning
  const retryCard = byId.get('acc-inv-list').children[0];
  const retryBtn = retryCard.children[2].children[4];
  assert.ok(retryBtn, 'cleanup_pending card must expose Retry button');
  retryBtn.click();
  await flush();
  assert.ok(
    !collectText(byId.get('acc-inv-list')).includes('Local cleanup pending'),
    'clean retry must clear persisted cleanup_pending warning',
  );

  // Join with invite code uses JoinPreview.org + string deviceName + string features
  byId.get('acc-join-code').value = '1234-5678';
  byId.get('acc-join-form').dispatchEvent({ type: 'submit', preventDefault() {} });
  await flush();
  assert.ok(collectText(byId.get('acc-join-preview-box')).includes('Partner Org'));
  const previewRow = byId.get('acc-join-preview-box').children[2];
  previewRow.children[0].click(); // Accept & Join
  await flush();
  assert.ok(
    calls.some(
      ([c, p]) =>
        c === 'cmd_join' &&
        p.code === '1234-5678' &&
        typeof p.deviceName === 'string' &&
        typeof p.features === 'string' &&
        p.features.includes('desktop_view'),
    ),
    'cmd_join must send non-null string deviceName and comma-separated string features',
  );
  assert.equal(byId.get('acc-inv-count').textContent, '2');

  // Leave first invitation cleanly
  const updatedInvCard = byId.get('acc-inv-list').children[0];
  const updatedInvActions = updatedInvCard.children[2].children;
  updatedInvActions[1].click(); // Leave -> reveals Confirm
  updatedInvActions[2].click(); // Confirm leave
  await flush();
  assert.ok(
    calls.some(([c, p]) => c === 'cmd_leave' && p.inviteId === '65f0000000000000000000e1'),
    'cmd_leave must receive grant.invite_id from tuple',
  );
  assert.equal(byId.get('acc-inv-count').textContent, '1');

  // P1-D ordering 1: same-account identityReset fires BEFORE cmd_leave resolves with reload_pending=true
  nextLeaveHandler = async () => {
    authEpoch += 1;
    for (const fn of listeners.identityReset || []) {
      fn({ authEpoch, identityKey: 'acct-alice', signedIn: true, reason: 'account_switch' });
    }
    return {
      left: true,
      signed_out: false,
      reload_pending: true,
      reload_error: 'Service reload still pending (ordering 1)',
      snapshot: { identity_key: 'acct-alice' },
    };
  };
  const invCardOrd1 = byId.get('acc-inv-list').children[0];
  invCardOrd1.children[2].children[1].click(); // Leave
  invCardOrd1.children[2].children[2].click(); // Confirm
  await flush();
  assert.ok(
    byId.get('account-error').textContent.includes('ordering 1'),
    'P1-D ordering 1: reload_pending warning must survive same-account identityReset before resolve',
  );
  assert.ok(
    collectText(byId.get('acc-inv-list')).includes('ordering 1'),
    'P1-D ordering 1: per-invite reload warning must remain rendered after refresh',
  );

  // P1-D ordering 2: cmd_leave resolves with reload_pending=true FIRST, THEN same-account identityReset fires
  nextLeaveHandler = async () => ({
    left: true,
    signed_out: false,
    reload_pending: true,
    reload_error: 'Service reload still pending (ordering 2)',
    snapshot: { identity_key: 'acct-alice' },
  });
  const invCardOrd2 = byId.get('acc-inv-list').children[0];
  invCardOrd2.children[2].children[1].click();
  invCardOrd2.children[2].children[2].click();
  await flush();
  authEpoch += 1;
  for (const fn of listeners.identityReset || []) {
    fn({ authEpoch, identityKey: 'acct-alice', signedIn: true, reason: 'account_switch' });
  }
  await flush();
  assert.ok(
    byId.get('account-error').textContent.includes('ordering 2'),
    'P1-D ordering 2: reload_pending warning must survive same-account identityReset after resolve',
  );
  assert.ok(
    collectText(byId.get('acc-inv-list')).includes('ordering 2'),
    'P1-D ordering 2: per-invite reload warning must remain rendered after same-account identityReset',
  );

  // Same-account identityReset during an in-flight join preview / refresh must
  // re-enable buttons and clear transient "Checking invitation…" while preserving warnings.
  byId.get('acc-refresh-btn').disabled = true;
  byId.get('acc-join-code').value = '1234-5678';
  byId.get('acc-join-form').dispatchEvent({ type: 'submit', preventDefault() {} });
  authEpoch += 1;
  for (const fn of listeners.identityReset || []) {
    fn({ authEpoch, identityKey: 'acct-alice', signedIn: true, reason: 'account_switch' });
  }
  await flush();
  assert.equal(byId.get('acc-refresh-btn').disabled, false, 'Refresh button must not remain stuck disabled');
  assert.equal(byId.get('acc-join-preview-btn').disabled, false, 'Join preview button must not remain stuck disabled');
  assert.equal(byId.get('acc-join-msg').textContent, '', 'Transient checking message must be cleared');
  assert.ok(
    byId.get('account-error').textContent.includes('ordering 2'),
    'Persisted pending warning must stay visible after same-account reset',
  );

  // Advanced / SSH sharing button opens `sent` (not `received`)
  byId.get('acc-share-advanced-web').click();
  await flush();
  assert.ok(calls.some(([c, p]) => c === 'cmd_open_account' && p.section === 'sent'));

  // Genuine account switch clears all cached lists, DOM, pending warnings, AND both forms
  byId.get('acc-share-recipient').value = 'leftover@example.com';
  byId.get('acc-share-duration').value = 'permanent';
  byId.get('acc-share-control').checked = true;
  byId.get('acc-join-code').value = '9999-8888';
  authEpoch += 1;
  identityKey = 'acct-bob';
  for (const fn of listeners.identityReset || []) {
    fn({ authEpoch, identityKey: 'acct-bob', signedIn: true, reason: 'account_switch' });
  }
  assert.equal(byId.get('account-error').textContent, '');
  assert.equal(byId.get('acc-received-count').textContent, '0');
  assert.equal(byId.get('acc-sent-count').textContent, '0');
  assert.equal(byId.get('acc-received-list').children.length, 0);
  assert.equal(byId.get('acc-sent-list').children.length, 0);
  assert.equal(byId.get('acc-share-recipient').value, '');
  assert.equal(byId.get('acc-share-duration').value, '86400');
  assert.equal(byId.get('acc-share-control').checked, false);
  assert.equal(byId.get('acc-join-code').value, '');
  assert.equal(byId.get('acc-join-preview-btn').disabled, false);

  console.log('sharing-invitations.cjs: all assertions passed');
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
