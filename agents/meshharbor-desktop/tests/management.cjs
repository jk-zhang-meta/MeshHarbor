// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
// A local fake DOM and a deterministic Tauri transport. No WebView or daemon.
'use strict';
const assert = require('node:assert/strict');
const test = require('node:test');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const front = path.join(__dirname, '../src/front');
const { MESSAGES } = require(path.join(front, 'i18n.js'));
const html = fs.readFileSync(path.join(front, 'index.html'), 'utf8');
const read = 'cmd_management_status', write = 'cmd_set_management';
const offer = 'cmd_management_offer', request = 'cmd_request_management';
const poll = 'cmd_poll_management', cancel = 'cmd_cancel_management';
const proposed = {
  device_name: 'Example PC', operator: 'Example operator', server_url: 'https://example.invalid',
  revision: 'revision-1',
};
const enrollment = {
  ...proposed, agent_id: '1'.repeat(24), tenant_id: '2'.repeat(24),
  kind: 'account', active: false, can_enable: true, can_withdraw: false, cleanup_pending: false,
};
const tick = () => new Promise(resolve => setImmediate(resolve));

class Element {
  constructor(tag) {
    this.tag = tag;
    this.checked = this.disabled = this.hidden = false;
    this.dataset = {};
    this.children = [];
    this.events = {};
    this.text = '';
  }
  get textContent() { return this.text + this.children.map(c => c.textContent).join(' '); }
  set textContent(value) { this.text = String(value); this.children = []; }
  append(...children) { this.children.push(...children); }
  replaceChildren(...children) { this.text = ''; this.children = children; }
  addEventListener(name, callback) { this.events[name] = callback; }
  setAttribute(name, value) { this[name] = value; }
  focus() {}
  all() { return [this, ...this.children.flatMap(c => c.all())]; }
  async fire(name) { this.events[name](); await tick(); }
}

async function page(respond, lang = 'en') {
  const elements = {}, events = {}, listeners = {}, calls = [], timers = new Map(), leases = [];
  let clock = Date.UTC(2026, 0, 1), nextTimer = 0, refreshes = 0, mode = 'idle';
  for (const id of ['ov-management', 'mg-refresh', 'mg-feedback', 'mg-list']) {
    assert.ok(html.includes('id="' + id + '"'));
    elements[id] = new Element('div');
  }
  const document = {
    hidden: false, createElement: tag => new Element(tag),
    addEventListener: (name, cb) => { events[name] = cb; },
  };
  const api = {
    $: id => elements[id], on: (key, cb) => { listeners[key] = cb; },
    currentView: () => 'overview', appMode: () => mode, get: () => null,
    fmtLocaleDateTime: value => new Date(value).toISOString(),
    parseGuiError: error => error?.code ? error : null,
    validateDefaultServerUrl(value) {
      const url = new URL(value);
      return { ok: !url.username && !url.password && !url.search && !url.hash };
    },
    setLifecycleLease(...args) { leases.push(args); },
    refreshAccountState: () => { refreshes++; }, refreshStatus() {}, refreshDeviceView() {},
    invoke(name, body) {
      const arg = body && JSON.parse(JSON.stringify(body));
      calls.push([name, arg]);
      return respond(name, arg, clock);
    },
  };
  const i18n = { t: (key, params) => MESSAGES[lang][key].replace(/\{(\w+)\}/g, (_, k) => params[k]) };
  vm.runInNewContext(fs.readFileSync(path.join(front, 'management.js'), 'utf8'), {
    window: { MeshHarbor: api, MeshHarborI18n: i18n }, document, URL,
    Date: class extends Date { static now() { return clock; } },
    setTimeout(cb, ms) { timers.set(++nextTimer, { cb, at: clock + ms }); return nextTimer; },
    clearTimeout(id) { timers.delete(id); },
  });
  events.DOMContentLoaded();
  await tick();
  const root = elements['mg-list'];
  const button = (name, index = 0) => root.all().filter(el => el.dataset.action === name)[index];
  const click = async (name, index) => {
    const control = button(name, index);
    assert.ok(control && !control.disabled, 'expected enabled ' + name);
    await control.fire('click');
  };
  return {
    root, calls, listeners, events, document, timers, button, click, leases, setMode: value => { mode = value; },
    refreshes: () => refreshes, feedback: () => elements['mg-feedback'].textContent,
    async check() {
      const box = root.all().find(el => el.type === 'checkbox');
      assert.equal(box.checked, false);
      box.checked = true;
      await box.fire('change');
    },
    async advance(ms) {
      clock += ms;
      for (const [id, item] of [...timers]) {
        if (item.at > clock) continue;
        timers.delete(id);
        item.cb();
      }
      await tick();
    },
  };
}

test('opening or refreshing an upgraded device grants nothing, and a stale review cannot grant access', async () => {
  const p = await page(() => ({ enrollments: [enrollment] }));
  assert.deepEqual(p.calls.map(c => c[0]), [read]);
  for (const value of [proposed.server_url, proposed.operator, proposed.device_name]) {
    assert.ok(p.root.textContent.includes(value));
  }
  await p.click('review');
  const old = p.button('enable');
  assert.equal(old.disabled, true);
  await old.fire('click');
  await p.check();
  assert.equal(old.disabled, false);
  p.listeners.identityReset();
  await tick();
  await old.fire('click');
  assert.ok(p.calls.every(c => c[0] === read));
});

test('an exact local selection is required, then revocation takes one click on that enrollment', async () => {
  const second = { ...enrollment, kind: 'invite', agent_id: '3'.repeat(24), revision: 'second' };
  let active = false;
  const p = await page((name, body) => {
    if (name === write) active = body.enabled;
    return { enrollments: [{ ...enrollment, can_enable: false }, { ...second, active }] };
  });
  assert.equal(p.button('review', 1), undefined);
  await p.click('review');
  await p.check();
  await p.click('enable');
  assert.equal(active, true);
  await p.click('revoke');
  assert.equal(active, false);
  assert.deepEqual(p.calls.filter(c => c[0] === write), [true, false].map(enabled => [write, {
    agentId: second.agent_id, tenantId: second.tenant_id, serverUrl: second.server_url,
    revision: second.revision, enabled,
  }]));
});

test('only a verified empty status offers managed enrollment, never an unavailable or malformed response', async () => {
  for (const result of [null, {}, { enrollments: [null] }, { enrollments: [enrollment] }]) {
    const p = await page(() => result);
    assert.equal(p.button('offer'), undefined);
    assert.equal(p.calls.length, 1);
  }
  const p = await page(() => { throw new Error('untrusted detail'); });
  assert.equal(p.button('offer'), undefined);
  assert.ok(!p.feedback().includes('untrusted detail'));
});

test('a suspended authorization can be withdrawn and pending cleanup can only retry withdrawal', async () => {
  for (const lang of ['en', 'zh-CN']) {
    let cleanup = false, ended = false;
    const p = await page((name, body) => {
      if (name === write) {
        assert.equal(body.enabled, false);
        if (!cleanup) {
          cleanup = true;
          throw new Error('cleanup still pending');
        }
        ended = true;
      }
      const selected = ended ? enrollment : {
        ...enrollment, operator: 'Previously accepted operator', can_withdraw: true,
        can_enable: false, cleanup_pending: cleanup,
      };
      return { enrollments: [selected] };
    }, lang);
    assert.ok(p.root.textContent.includes('Previously accepted operator'));
    assert.ok(p.button('revoke'));
    assert.equal(p.button('review'), undefined);
    assert.ok(p.root.textContent.includes(MESSAGES[lang]['mg.suspended']));
    await p.click('revoke');
    assert.ok(p.root.textContent.includes(MESSAGES[lang]['mg.cleanupPending']));
    assert.equal(p.button('review'), undefined);
    assert.equal(p.button('enable'), undefined);
    assert.equal(p.button('retry-withdraw').textContent, MESSAGES[lang]['mg.retryWithdrawal']);
    assert.equal(p.calls.filter(c => c[0] === write).length, 1);
    await p.click('retry-withdraw');
    assert.deepEqual(p.calls.filter(c => c[0] === write).map(c => c[1].enabled), [false, false]);
    assert.ok(p.button('review'));
  }
});

test('unavailable enrollments are counted without hiding verified rows or implying standby', async () => {
  for (const lang of ['en', 'zh-CN']) {
    const p = await page(() => ({ enrollments: [enrollment], unavailable_count: 2 }), lang);
    assert.ok(p.root.textContent.includes(MESSAGES[lang]['mg.partial'].replace('{count}', '2')));
    assert.ok(p.button('review'));
    await p.click('review');
    assert.ok(p.root.textContent.includes(MESSAGES[lang]['mg.partial'].replace('{count}', '2')));
    const unknown = await page(() => ({ enrollments: [], unavailable_count: 2 }), lang);
    assert.equal(unknown.button('offer'), undefined);
    assert.ok(unknown.root.textContent.includes(MESSAGES[lang]['mg.partial'].replace('{count}', '2')));
    for (const invalid of [-1, 1.5, '0', null]) {
      const bad = await page(() => ({enrollments: [], unavailable_count: invalid}), lang);
      assert.equal(bad.button('offer'), undefined);
    }
  }
});

test('the dedicated registration review discloses its term and early withdrawal', async () => {
  for (const lang of ['en', 'zh-CN']) {
    const p = await page(standalone(() => ({})), lang);
    await p.click('offer');
    assert.match(p.root.textContent, /3 × 365/);
    assert.match(p.root.textContent, lang === 'en' ? /revoke.*at any time/i : /随时.*撤销/);
    for (const kind of ['managed', 'account', 'invite']) {
      const active = await page(() => ({ enrollments: [{ ...enrollment, active: true, kind }] }), lang);
      assert.ok(active.root.textContent.includes(MESSAGES[lang]['mg.withdraw']));
      assert.equal(active.root.textContent.includes(MESSAGES[lang]['mg.managedExit']), kind === 'managed');
    }
  }
});

function standalone(respond, lifetime = 10000) {
  return (name, body, now) => {
    if (name === read) return { enrollments: [] };
    if (name === offer) return proposed;
    if (name === request) return { request_id: 'private-request', expires_at: new Date(now + lifetime).toISOString() };
    return respond(name, body);
  };
}

test('standby needs explicit informed opt-in and operator approval, with bounded polling', async () => {
  let count = 0;
  const p = await page(standalone(() => ({ state: ++count === 1 ? 'waiting' : 'enrolled' })), 'zh-CN');
  await p.click('offer');
  assert.equal(p.button('request').disabled, true);
  assert.ok(p.root.textContent.includes(proposed.operator));
  assert.ok(p.root.textContent.includes(proposed.server_url));
  assert.deepEqual(p.calls.map(c => c[0]), [read, offer]);
  await p.check();
  await p.click('request');
  assert.deepEqual(p.calls.at(-1), [request, {
    serverUrl: proposed.server_url, revision: proposed.revision, deviceName: proposed.device_name,
  }]);
  assert.ok(!p.root.textContent.includes('private-request'));
  await p.advance(2999);
  assert.equal(count, 0);
  await p.advance(1);
  assert.equal(count, 1);
  await p.advance(3000);
  assert.equal(count, 2);
  assert.equal(p.timers.size, 0);
  assert.equal(p.refreshes(), 1);
  assert.deepEqual(p.leases, [['login_interactive', true, 'management'], ['login_interactive', false, 'management']]);
  assert.equal(p.calls.at(-1)[0], read);
});

test('pending requests show only a valid matching reference and keep the unformatted ID for commands', async () => {
  const id = 'abcdef123456abcdef123456';
  const reference = 'abcdef-123456-abcdef-123456';
  for (const lang of ['en', 'zh-CN']) {
    for (const value of [id, id.toUpperCase(), id.slice(1), id + 'f', id + '\n', 'x'.repeat(24)]) {
      const transport = standalone(name => ({ state: name === cancel ? 'cancelled' : 'waiting' }));
      const p = await page((name, body, now) => {
        const result = transport(name, body, now);
        if (name === request) result.request_id = value;
        return result;
      }, lang);
      await p.click('offer');
      await p.check();
      await p.click('request');
      const label = lang === 'en' ? 'Request ID' : '申请编号';
      assert.equal(p.root.textContent.includes(label), value === id);
      assert.equal(p.root.textContent.includes(reference), value === id);
      assert.ok(!p.root.textContent.includes(value));
      if (value === id) {
        await p.advance(3000);
        assert.ok(p.root.textContent.includes(reference));
        await p.click('cancel');
        assert.deepEqual(p.calls.filter(([cmd]) => [poll, cancel].includes(cmd)),
          [[poll, { requestId: id }], [cancel, { requestId: id }]]);
        assert.ok(!p.root.textContent.includes(reference));
      }
    }
  }
});

test('a request can be cancelled before approval without a late poll changing the result', async () => {
  let finish;
  const p = await page(standalone(name => name === poll
    ? new Promise(resolve => { finish = resolve; }) : { state: 'cancelled' }));
  await p.click('offer');
  await p.check();
  await p.click('request');
  await p.advance(3000);
  await p.click('cancel');
  finish({ state: 'enrolled' });
  await tick();
  assert.deepEqual(p.calls.find(c => c[0] === cancel), [cancel, { requestId: 'private-request' }]);
  assert.equal(p.refreshes(), 0);
  assert.equal(p.timers.size, 0);
  assert.ok(p.button('offer'));
});

test('the 600-second deadline waits for an in-flight native decision, without re-polling', async () => {
  for (const state of ['enrolled', 'cancelled', 'waiting', undefined]) {
    let reply;
    const p = await page(standalone(() => new Promise(resolve => { reply = resolve; }), 600000));
    await p.click('offer');
    await p.check();
    await p.click('request');
    await p.advance(597000);
    if (state === 'cancelled') await p.click('cancel');
    await p.advance(3000);
    assert.equal(p.leases.at(-1)[1], true, 'the deadline must not discard a pending response');
    assert.equal(p.button('offer'), undefined);
    reply({ state });
    await tick();
    assert.equal(p.refreshes(), state === 'enrolled' ? 1 : 0);
    assert.match(p.feedback(), state === 'enrolled' ? /approved/ : state === 'cancelled' ?
      /cancelled/ : state === 'waiting' ? /expired/ : /Could not confirm/);
    assert.equal(p.calls.filter(c => c[0] === poll).length, 1);
    assert.equal(p.leases.at(-1)[1], false);
    assert.equal(p.timers.size, 0);
  }
});

test('an expired request stops even if the operator service is unavailable', async () => {
  const p = await page(standalone(() => { throw new Error('private-request'); }));
  await p.click('offer');
  await p.check();
  await p.click('request');
  await p.advance(3000);
  assert.ok(!p.feedback().includes('private-request'));
  assert.ok(p.button('retry'));
  await p.advance(6000);
  assert.equal(p.calls.filter(c => c[0] === poll).length, 1, 'no repeated native prompts');
  await p.advance(1000);
  assert.equal(p.timers.size, 0);
  assert.equal(p.refreshes(), 0);
  assert.ok(p.button('offer'));
});

test('unverified administrative approval never retries or exposes service errors', async () => {
  const denied = () => { throw { operation: 'management', code: 'ADMIN_REQUIRED', message: 'internal-only' }; };
  for (const lang of ['en', 'zh-CN']) {
    const p = await page(standalone(denied), lang);
    await p.click('offer');
    await p.check();
    await p.click('request');
    await p.advance(3000);
    assert.equal(p.feedback(), MESSAGES[lang]['mg.requiresSystem']);
    assert.ok(p.button('cancel'));
    p.events['meshharbor:lang']();
    await p.advance(3000);
    assert.equal(p.feedback(), MESSAGES[lang]['mg.requiresSystem']);
    assert.equal(p.calls.filter(([cmd]) => cmd === poll).length, 1);
    const existing = await page(name => name === write ? denied() : { enrollments: [enrollment] }, lang);
    await existing.click('review');
    await existing.check();
    await existing.click('enable');
    assert.equal(existing.feedback(), MESSAGES[lang]['mg.requiresSystem']);
  }
});

test('a saved change pending service restart is not success, failure or a cancellable application', async () => {
  const saved = () => { throw { operation: 'management_restart', code: 'SERVICE_BUSY', message: 'internal-only' }; };
  const p = await page(standalone(saved));
  await p.click('offer');
  await p.check();
  await p.click('request');
  await p.advance(3000);
  assert.equal(p.feedback(), MESSAGES.en['mg.restartPending']);
  assert.equal(p.button('cancel'), undefined);
  assert.equal(p.button('retry'), undefined);
  assert.equal(p.refreshes(), 0);
  assert.equal(p.timers.size, 0);
  assert.deepEqual(p.leases.at(-1), ['login_interactive', false, 'management']);
  const revoked = await page(name => name === write ? saved() :
    { enrollments: [{ ...enrollment, kind: 'managed', active: true, can_withdraw: true }] });
  await revoked.click('revoke');
  assert.equal(revoked.feedback(), MESSAGES.en['mg.restartPending']);
  assert.deepEqual(revoked.calls.map(([cmd]) => cmd), [read, write]);
  const waiting = await page(saved);
  assert.equal(waiting.feedback(), MESSAGES.en['mg.restartPending']);
  assert.equal(waiting.button('offer'), undefined);
});

test('a failed native prompt pauses until explicit retry, and server rejection is final', async () => {
  let attempts = 0;
  const p = await page(standalone(() => {
    if (++attempts === 1) throw new Error('native request declined');
    return { state: attempts === 2 ? 'waiting' : 'rejected' };
  }));
  await p.click('offer');
  await p.check();
  await p.click('request');
  await p.advance(3000);
  assert.ok(p.button('retry'));
  p.events['meshharbor:lang']();
  await p.advance(3000);
  assert.equal(attempts, 1);
  await p.click('retry');
  assert.equal(attempts, 2);
  assert.equal(p.button('retry'), undefined);
  await p.advance(3000);
  assert.equal(attempts, 3);
  assert.equal(p.timers.size, 0);
  assert.equal(p.refreshes(), 0);
  assert.match(p.feedback(), /declined/);
});

test('an uncertain cancellation cannot consume approval, including after hide and restore', async () => {
  let attempts = 0;
  const p = await page(standalone(() => {
    if (++attempts === 1) throw new Error('lost response');
    return { state: 'cancelled' };
  }));
  await p.click('offer');
  await p.check();
  await p.click('request');
  await p.click('cancel');
  p.document.hidden = true;
  p.events.visibilitychange();
  await p.advance(3000);
  p.document.hidden = false;
  p.events.visibilitychange();
  await p.advance(3000);
  assert.equal(p.button('retry'), undefined);
  assert.equal(p.calls.filter(c => c[0] === poll).length, 0);
  await p.click('cancel');
  assert.equal(attempts, 2);
  assert.equal(p.timers.size, 0);
  assert.equal(p.leases.at(-1)[1], false);
});

test('hidden requests keep the cancellation context but cannot poll or outlive expiry', async () => {
  const p = await page(standalone(() => ({ state: 'waiting' })));
  await p.click('offer');
  await p.check();
  await p.click('request');
  p.document.hidden = true;
  p.events.visibilitychange();
  await p.advance(5000);
  assert.equal(p.leases.at(-1)[1], true);
  assert.equal(p.calls.filter(c => c[0] === poll).length, 0);
  await p.advance(5000);
  assert.equal(p.timers.size, 0);
  assert.equal(p.leases.at(-1)[1], false);
  p.document.hidden = false;
  p.events.visibilitychange();
  await tick();
  assert.ok(p.button('offer'));
});

test('invalid operator identity, URL and revision never present an approval action', async () => {
  for (const invalid of [
    { operator: '' }, { operator: 'X\u202eOperator' }, { revision: '' },
    { server_url: 'https://example.invalid/?detail=redacted' }, { server_url: 'http://example.invalid' },
  ]) {
    const p = await page(name => name === read ? { enrollments: [] } : { ...proposed, ...invalid });
    await p.click('offer');
    assert.equal(p.button('request'), undefined);
    assert.deepEqual(p.calls.map(c => c[0]), [read, offer]);
  }
});

test('an operator selection is cleared when the server changes or the overview is hidden', async () => {
  for (const event of ['meshharbor:default-server', 'visibilitychange']) {
    const p = await page(standalone(() => ({ state: 'waiting' })));
    await p.click('offer');
    await p.check();
    const previous = p.button('request');
    if (event === 'visibilitychange') p.document.hidden = true;
    p.events[event]();
    await tick();
    await previous.fire('click');
    assert.equal(p.calls.filter(c => c[0] === request).length, 0);
    assert.equal(p.leases.length, 0);
  }
});

test('a managed device can revoke even when new grants are blocked, and a conflicting result is not success', async () => {
  const item = { ...enrollment, kind: 'managed', active: true, can_enable: false };
  const p = await page(() => ({ enrollments: [item] }));
  assert.equal(p.button('offer'), undefined);
  await p.click('revoke');
  assert.match(p.feedback(), /Could not confirm/);
  assert.equal(p.calls.filter(c => c[0] === write).length, 1);
});

test('only a management-only registration can disappear after a successful revocation', async () => {
  for (const kind of ['managed', 'account', 'invite']) {
    const p = await page(name => ({ enrollments: name === write ? [] : [{ ...enrollment, kind, active: true }] }));
    await p.click('revoke');
    assert.match(p.feedback(), kind === 'managed' ? /revoked/ : /Could not confirm/);
  }
});

test('a later identity reset defeats stale status replies and a signed-in account cannot enter the anonymous flow', async () => {
  let finish;
  const p = await page(() => new Promise(resolve => { finish = resolve; }));
  p.listeners.identityReset();
  finish({ enrollments: [enrollment] });
  await tick();
  assert.equal(p.root.textContent, '');
  p.setMode('signedIn');
  p.listeners.auth();
  finish({ enrollments: [] });
  await tick();
  assert.equal(p.button('offer'), undefined);
  assert.ok(p.calls.every(c => c[0] === read));
});

test('daemon changes during a delayed status read suppress the obsolete reply and coalesce one fresh read', async () => {
  for (const fail of [false, true]) {
    const replies = [];
    const p = await page(() => new Promise((resolve, reject) => replies.push({ resolve, reject })));
    const change = detail => p.events['meshharbor:daemon-events']({ detail });
    change({ config: true });
    change({ reconnected: true });
    change({ config: true });
    assert.equal(p.calls.length, 1, 'one in-flight status read');
    if (fail) replies[0].reject(new Error('stale transport error'));
    else replies[0].resolve({ enrollments: [enrollment] });
    await tick();
    assert.equal(p.button('review'), undefined, 'never offer access against a superseded identity');
    assert.deepEqual(p.calls.map(([name]) => name), [read, read]);
    replies[1].resolve({ enrollments: [{ ...enrollment, operator: 'Current operator', active: true, can_withdraw: true }] });
    await tick();
    assert.ok(p.button('revoke'));
    assert.ok(p.root.textContent.includes('Current operator'));
    assert.ok(!p.root.textContent.includes(enrollment.operator));
    assert.equal(p.calls.length, 2);
  }
});

test('daemon changes during a delayed write refresh both rows without repeating the mutation', async () => {
  const second = { ...enrollment, agent_id: '3'.repeat(24), operator: 'Earlier operator' };
  const updated = { ...second, operator: 'Current operator', active: true, can_withdraw: true, revision: 'new' };
  for (const enabled of [true, false]) {
    for (const fail of [false, true]) {
      let writeReply, freshReply;
      const before = { ...enrollment, active: !enabled, can_withdraw: !enabled };
      const after = { ...enrollment, active: enabled, can_withdraw: enabled };
      const p = await page(name => {
        if (name === write) return new Promise((resolve, reject) => { writeReply = { resolve, reject }; });
        if (!writeReply) return { enrollments: [before, second] };
        return new Promise(resolve => { freshReply = resolve; });
      });
      if (enabled) {
        await p.click('review');
        await p.check();
        await p.click('enable');
      } else {
        await p.click('revoke');
      }
      for (const detail of [{ config: true }, { reconnected: true }, { config: true }]) {
        p.events['meshharbor:daemon-events']({ detail });
      }
      assert.deepEqual(p.calls.map(([name]) => name), [read, write]);
      if (fail) writeReply.reject(new Error('obsolete service reply'));
      else writeReply.resolve({ enrollments: [after, second] });
      await tick();
      assert.deepEqual(p.calls.map(([name]) => name), [read, write, read]);
      assert.ok(!p.root.textContent.includes(second.operator));
      assert.equal(p.button('review'), undefined);
      freshReply({ enrollments: [fail ? before : after, updated] });
      await tick();
      const row = p.root.children[1];
      assert.ok(row.textContent.includes(updated.operator));
      assert.ok(row.all().some(el => el.dataset.action === 'revoke'));
      assert.ok(!p.root.textContent.includes(second.operator));
      assert.deepEqual(p.calls.map(([name]) => name), [read, write, read]);
      assert.equal(p.calls[1][1].agentId, before.agent_id);
      assert.equal(p.calls[1][1].enabled, enabled);
    }
  }
});

test('the two language versions disclose the operator scope and leave ordinary invitations separate', () => {
  assert.match(html, /src="management\.js"/);
  for (const id of ['join-card', 'login-card', 'ob-switch-card']) {
    const start = html.indexOf('id="' + id + '"');
    assert.ok(start >= 0 && html.slice(start, start + 1600).includes('data-i18n="mg.onboarding"'));
  }
  for (const lang of ['en', 'zh-CN']) {
    const scope = MESSAGES[lang]['mg.scope'];
    const terms = lang === 'en' ? ['paired', 'SSH', 'commands', 'read and write files', 'control the desktop', 'clipboard',
      'without asking', 'local service switches', 'revoke'] :
      ['已配对', 'SSH', '执行命令', '读写文件', '控制桌面', '剪贴板', '不再逐次询问', '本机服务开关', '撤销管理授权'];
    for (const term of terms) assert.ok(scope.includes(term));
  }
});
