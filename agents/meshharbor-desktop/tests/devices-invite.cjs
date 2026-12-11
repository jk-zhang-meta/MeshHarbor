// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//
// Headless unit test for the "invited" badge on the devices list: an invited
// device's window → joined / ends / total / remaining, counted at the moment
// asked; nothing for a row without a readable window.
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');

const realm = {
  window: {
    MeshHarbor: {
      $: () => null,
      invoke: async () => ({}),
      show() {},
      hide() {},
      fmtRelative: () => '',
      fmtLocaleDateTime: (ms) => new Date(ms).toISOString(),
      on() {},
      get: () => null,
      currentView: () => 'overview',
    },
    addEventListener() {},
  },
  document: {
    addEventListener() {},
    querySelectorAll: () => [],
    visibilityState: 'hidden',
  },
  navigator: {},
  setTimeout,
  clearTimeout,
};
const source = fs.readFileSync(path.join(__dirname, '../src/front/devices.js'), 'utf8');
vm.runInNewContext(source, realm);
const { inviteFacts, inviteTooltip } = realm.window.MeshHarborDevices;

const WIN = { joined_at: '2026-12-01T00:00:00Z', access_until: '2026-12-31T12:00:00Z' };
const UNTIL = Date.parse(WIN.access_until);
const MIN = 60000;

// Unreadable or absent → no badge.
assert.equal(inviteFacts(undefined, Date.now()), null);
assert.equal(inviteFacts({ joined_at: 'x', access_until: WIN.access_until }, Date.now()), null);
assert.equal(inviteTooltip(null, Date.now()), '');

// Ten days in: whole length and what is left, counted at `now`.
const f = JSON.parse(JSON.stringify(inviteFacts(WIN, Date.parse('2026-12-11T06:00:00Z'))));
assert.deepEqual(f, {
  joined: '2026-12-01T00:00:00.000Z',
  ends: '2026-12-31T12:00:00.000Z',
  total: '30 d 12 h',
  remaining: '20 d 6 h',
  expired: false,
  endingSoon: false,
});

// The last hour turns the chip amber; past the deadline it says ended.
const soon = inviteFacts(WIN, UNTIL - 30 * MIN);
assert.equal(soon.remaining, '30 min');
assert.equal(soon.endingSoon, true);
const past = inviteFacts(WIN, UNTIL + MIN);
assert.equal(past.remaining, 'ended');
assert.equal(past.expired, true);
assert.equal(inviteFacts(WIN, UNTIL - 20000).remaining, '1 min');

// The hover text: a heading and the four facts, one per line.
assert.equal(
  inviteTooltip(WIN, Date.parse('2026-12-21T12:00:00Z')),
  [
    'Invited device',
    'Joined: 2026-12-01T00:00:00.000Z',
    'Ends: 2026-12-31T12:00:00.000Z',
    'Total: 30 d 12 h',
    'Remaining: 10 d 0 h',
  ].join('\n'),
);

console.log('devices-invite: ok');
