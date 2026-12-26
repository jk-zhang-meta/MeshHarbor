// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
/*
 * Native Sharing & Invitations view (`#/account`).
 *
 * Unifies:
 *   A) Shared with me (`cmd_received_device_shares` + 1-click `cmd_open_shared_remote`)
 *   B) Share my devices & Sent shares (`cmd_owned_account_devices`, `cmd_sent_device_shares`,
 *      `cmd_create_device_share`, `cmd_revoke_device_share` + web fallback via `cmd_open_account`)
 *   C) Temporary invitations on this device (`cmd_invitations`, `cmd_join_preview`,
 *      `cmd_join`, `cmd_invite_features`, `cmd_leave`)
 *
 * All DOM nodes are built strictly via createElement + textContent (no raw HTML
 * string sinks). Zero bearer tokens ever cross IPC.
 */
(function () {
  'use strict';
  const R = window.MeshHarbor;
  const $ = R.$;
  const invoke = R.invoke;
  const t = (key, params, fallback) =>
    window.MeshHarborI18n ? window.MeshHarborI18n.t(key, params) : fallback;

  const ALL_INVITE_FEATURES = [
    ['desktop_view', 'acc.invites.featView', 'View screen'],
    ['desktop_control', 'acc.invites.featControl', 'Control'],
    ['clipboard', 'acc.invites.featClipboard', 'Clipboard'],
    ['files', 'acc.invites.featFiles', 'Files'],
    ['ssh', 'acc.invites.featSsh', 'SSH'],
    ['exec', 'acc.invites.featExec', 'Commands'],
    ['network', 'acc.invites.featNetwork', 'Network'],
  ];
  const DEFAULT_JOIN_FEATURES = ['desktop_view', 'desktop_control', 'clipboard', 'files'];

  let allLoadSeq = 0;
  let invLoadSeq = 0;
  let joinPreviewSeq = 0;
  let opEpoch = 0;
  let webOpenBusy = false;
  let receivedItems = [];
  let sentItems = [];
  let ownedDevices = [];
  let ownedDevicesTruncated = false;
  let ownedDevicesTotal = 0;
  let heldInvites = null;
  let lastHeldGrantsSignature = null;
  let lastIdentityKey = null;
  let activePendingBannerText = '';
  const invitePendingNotices = new Map();

  function identityKeyNow() {
    const k = R.get ? R.get('identityKey') : null;
    if (typeof k === 'string' && k) return k;
    const st = R.get ? R.get('accountState') : null;
    return st && typeof st.identity_key === 'string' && st.identity_key ? st.identity_key : null;
  }

  function syncObservedIdentityKey() {
    const k = identityKeyNow();
    if (k) lastIdentityKey = k;
    return k;
  }

  function isSameActiveAccount(startEpoch, startIdentityKey, resultIdentityKey) {
    if (!isSignedInNow()) return false;
    const curKey = identityKeyNow();
    if (startIdentityKey) {
      if (resultIdentityKey && resultIdentityKey !== startIdentityKey) return false;
      if (curKey && curKey !== startIdentityKey) return false;
      return Boolean(curKey === startIdentityKey || resultIdentityKey === startIdentityKey);
    }
    return epochNow() === startEpoch;
  }

  function computeHeldGrantsSignature(inv) {
    const grants = inv && Array.isArray(inv.grants) ? inv.grants : [];
    const normalized = grants.map((raw) => {
      const { agentId, grant } = normalizeHeldGrantEntry(raw);
      return [
        agentId,
        grant.invite_id || '',
        grant.org || '',
        grant.inviter || '',
        grant.access_until_ms || 0,
        grant.features_revision || 0,
        Boolean(grant.revocation_pending),
        ALL_INVITE_FEATURES.map(([name]) => Boolean(grant.features && grant.features[name] === true)),
      ];
    });
    return JSON.stringify(normalized);
  }

  function buildInviteFeaturePicker(initial) {
    const row = document.createElement('div');
    row.className = 'actions actions-compact';
    const boxes = {};
    const syncDeps = () => {
      const viewOn = Boolean(boxes.desktop_view && boxes.desktop_view.checked);
      for (const dep of ['desktop_control', 'clipboard']) {
        if (!boxes[dep]) continue;
        boxes[dep].disabled = !viewOn;
        if (!viewOn) boxes[dep].checked = false;
      }
    };
    for (const [name, lblKey, fallback] of ALL_INVITE_FEATURES) {
      const lbl = document.createElement('label');
      lbl.className = 'inline-check small';
      const cb = document.createElement('input');
      cb.type = 'checkbox';
      cb.checked =
        initial === null
          ? DEFAULT_JOIN_FEATURES.includes(name)
          : Boolean(initial && initial[name] === true);
      boxes[name] = cb;
      const sp = document.createElement('span');
      sp.textContent = t(lblKey, null, fallback);
      lbl.append(cb, document.createTextNode(' '), sp);
      row.appendChild(lbl);
    }
    if (boxes.desktop_view) {
      boxes.desktop_view.addEventListener('change', syncDeps);
    }
    syncDeps();
    return {
      el: row,
      readString() {
        syncDeps();
        const enabled = ALL_INVITE_FEATURES.map(([name]) => name).filter(
          (name) => boxes[name] && boxes[name].checked,
        );
        return enabled.length ? enabled.join(',') : 'none';
      },
    };
  }

  function normalizeHeldGrantEntry(entry) {
    if (Array.isArray(entry)) {
      return {
        agentId: typeof entry[0] === 'string' ? entry[0] : '',
        grant: entry[1] && typeof entry[1] === 'object' ? entry[1] : {},
      };
    }
    if (entry && typeof entry === 'object') {
      return {
        agentId: typeof entry.agent_id === 'string' ? entry.agent_id : '',
        grant: entry,
      };
    }
    return { agentId: '', grant: {} };
  }

  function epochNow() {
    return R.get ? R.get('authEpoch') || 0 : 0;
  }

  function isSignedInNow() {
    if (typeof R.appMode === 'function') return R.appMode() === 'signedIn';
    if (typeof R.isPersonalSignedIn === 'function') return !!R.isPersonalSignedIn();
    return true;
  }

  function isViewActive() {
    return typeof R.currentView === 'function' ? R.currentView() === 'account' : true;
  }

  function clearEl(el) {
    if (!el) return;
    if (typeof el.removeChild === 'function') {
      while (el.firstChild) el.removeChild(el.firstChild);
    } else {
      el.textContent = '';
    }
  }

  function setBanner(id, text) {
    const el = $(id);
    if (!el) return;
    if (text) {
      el.textContent = text;
      el.hidden = false;
    } else {
      el.textContent = '';
      el.hidden = true;
    }
  }

  function clearFeedback() {
    setBanner('account-error', '');
    setBanner('account-notice', '');
    setBanner('acc-share-form-msg', '');
    setBanner('acc-join-msg', '');
  }

  function formatErr(e, stage) {
    if (typeof R.formatGuiError === 'function') {
      return R.formatGuiError(e, stage);
    }
    return String(e && e.message ? e.message : e || t('err.unexpected', null, 'Something went wrong.'));
  }

  function isShareLive(s) {
    if (!s || s.revoked_at_ms != null) return false;
    const exp = Number(s.expires_at_ms || 0);
    return exp === 0 || exp > Date.now();
  }

  function hasRemotePerm(perms) {
    if (!perms || typeof perms !== 'object') return false;
    return Boolean(perms.desktop_view || perms.desktop_control || perms.files_read || perms.files_write);
  }

  function formatPerms(perms) {
    if (!perms || typeof perms !== 'object') return '—';
    const out = [];
    if (perms.desktop_control) out.push(t('acc.perm.control', null, 'Control'));
    else if (perms.desktop_view) out.push(t('acc.perm.view', null, 'View'));
    if (perms.files_read || perms.files_write) out.push(t('acc.perm.files', null, 'Files'));
    if (perms.ssh) out.push('SSH');
    return out.length ? out.join(' · ') : '—';
  }

  function formatExpiry(ms) {
    const num = Number(ms || 0);
    if (!num || num <= 0 || num >= 253402300799000) {
      return t('acc.expiry.permanent', null, 'Permanent');
    }
    return typeof R.fmtLocaleDateTime === 'function'
      ? R.fmtLocaleDateTime(num)
      : new Date(num).toLocaleString();
  }

  function shareStateLabel(s) {
    if (s.revoked_at_ms != null) return t('acc.state.revoked', null, 'Revoked');
    if (!isShareLive(s)) return t('acc.state.expired', null, 'Expired');
    return t('acc.state.active', null, 'Active');
  }

  function paintOwnedDeviceOptions() {
    const sel = $('acc-share-device');
    if (!sel) return;
    const prev = sel.value;
    clearEl(sel);
    if (!ownedDevices.length) {
      const opt = document.createElement('option');
      opt.value = '';
      opt.textContent = t('acc.shareForm.noDevices', null, 'No owned devices available');
      sel.appendChild(opt);
      sel.disabled = true;
      return;
    }
    sel.disabled = false;
    for (const d of ownedDevices) {
      const opt = document.createElement('option');
      opt.value = d.id || '';
      const label = d.display_name || d.name || d.id || '—';
      const st = d.status ? ' (' + d.status + ')' : '';
      opt.textContent = label + st;
      sel.appendChild(opt);
    }
    if (ownedDevicesTruncated) {
      const note = document.createElement('option');
      note.value = '';
      note.disabled = true;
      note.textContent = t(
        'acc.shareForm.truncated',
        { shown: ownedDevices.length, total: ownedDevicesTotal },
        'Showing first ' + ownedDevices.length + ' of ' + ownedDevicesTotal + ' devices (open Web for full search)',
      );
      sel.appendChild(note);
    }
    if (prev && ownedDevices.some((d) => d.id === prev)) {
      sel.value = prev;
    }
  }

  function paintReceivedList() {
    const list = $('acc-received-list');
    const empty = $('acc-received-empty');
    const countChip = $('acc-received-count');
    if (countChip) countChip.textContent = String(receivedItems.length);
    if (!list) return;
    clearEl(list);
    if (empty) empty.hidden = receivedItems.length > 0;
    for (const s of receivedItems) {
      const row = document.createElement('div');
      row.className = 'inv-summary-row';
      const info = document.createElement('div');
      const title = document.createElement('strong');
      title.textContent = s.device_display_name || s.device_name || s.device_id || '—';
      const meta = document.createElement('p');
      meta.className = 'muted small';
      meta.style.margin = '2px 0 0';
      const owner = s.owner_username || s.owner_user_id || '—';
      meta.textContent =
        t('acc.received.from', { owner }, 'From ' + owner) +
        ' · ' +
        formatPerms(s.permissions) +
        ' · ' +
        formatExpiry(s.expires_at_ms);
      info.append(title, meta);

      const right = document.createElement('div');
      right.className = 'actions actions-compact';
      const stateChip = document.createElement('span');
      const live = isShareLive(s);
      stateChip.className = live ? 'chip chip-ok' : 'chip chip-muted';
      stateChip.textContent = shareStateLabel(s);
      right.appendChild(stateChip);

      if (live && hasRemotePerm(s.permissions)) {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'primary sm';
        btn.textContent = t('acc.received.connect', null, 'Connect');
        btn.addEventListener('click', async () => {
          const epoch = epochNow();
          btn.disabled = true;
          setBanner('account-error', '');
          try {
            await invoke('cmd_open_shared_remote', { shareId: s.id });
          } catch (e) {
            if (epoch === epochNow()) setBanner('account-error', formatErr(e, 'open_shared_remote'));
          } finally {
            if (epoch === epochNow()) btn.disabled = false;
          }
        });
        right.appendChild(btn);
      }

      row.append(info, right);
      list.appendChild(row);
    }
  }

  function paintSentList() {
    const list = $('acc-sent-list');
    const empty = $('acc-sent-empty');
    const countChip = $('acc-sent-count');
    if (countChip) countChip.textContent = String(sentItems.length);
    if (!list) return;
    clearEl(list);
    if (empty) empty.hidden = sentItems.length > 0;
    for (const s of sentItems) {
      const row = document.createElement('div');
      row.className = 'inv-summary-row';
      const info = document.createElement('div');
      const title = document.createElement('strong');
      title.textContent = s.device_display_name || s.device_name || s.device_id || '—';
      const meta = document.createElement('p');
      meta.className = 'muted small';
      meta.style.margin = '2px 0 0';
      const recip = s.recipient_username || s.recipient_user_id || '—';
      meta.textContent =
        t('acc.sent.to', { recipient: recip }, 'To ' + recip) +
        ' · ' +
        formatPerms(s.permissions) +
        ' · ' +
        formatExpiry(s.expires_at_ms);
      info.append(title, meta);

      const right = document.createElement('div');
      right.className = 'actions actions-compact';
      const live = isShareLive(s);
      const stateChip = document.createElement('span');
      stateChip.className = live ? 'chip chip-ok' : 'chip chip-muted';
      stateChip.textContent = shareStateLabel(s);
      right.appendChild(stateChip);

      if (s.revoked_at_ms == null) {
        const revokeBtn = document.createElement('button');
        revokeBtn.type = 'button';
        revokeBtn.className = 'danger sm';
        revokeBtn.textContent = t('acc.sent.revoke', null, 'Revoke');
        revokeBtn.addEventListener('click', async () => {
          const epoch = epochNow();
          revokeBtn.disabled = true;
          setBanner('account-error', '');
          setBanner('account-notice', '');
          try {
            await invoke('cmd_revoke_device_share', {
              shareId: s.id,
              expectedRevision: Number(s.revision || 0),
            });
            if (epoch !== epochNow()) return;
            setBanner('account-notice', t('acc.sent.revokedNotice', null, 'Device share revoked.'));
            await refreshAll();
          } catch (e) {
            if (epoch === epochNow()) {
              setBanner('account-error', formatErr(e, 'revoke_device_share'));
              revokeBtn.disabled = false;
            }
          }
        });
        right.appendChild(revokeBtn);
      }

      row.append(info, right);
      list.appendChild(row);
    }
  }

  function paintHeldInvitations() {
    const list = $('acc-inv-list');
    const empty = $('acc-inv-empty');
    const countChip = $('acc-inv-count');
    const grants = heldInvites && Array.isArray(heldInvites.grants) ? heldInvites.grants : [];
    if (countChip) countChip.textContent = String(grants.length);
    if (!list) return;
    clearEl(list);
    if (empty) empty.hidden = grants.length > 0;

    for (const rawEntry of grants) {
      const { agentId, grant } = normalizeHeldGrantEntry(rawEntry);
      const card = document.createElement('div');
      card.className = 'inv-summary-row';
      card.style.flexDirection = 'column';
      card.style.alignItems = 'stretch';
      card.style.gap = '6px';

      const head = document.createElement('div');
      head.style.display = 'flex';
      head.style.justifyContent = 'space-between';
      head.style.alignItems = 'center';
      head.style.gap = '8px';
      const who = document.createElement('strong');
      who.textContent = grant.org || grant.inviter || agentId || grant.invite_id || '—';
      const badge = document.createElement('span');
      badge.className = 'chip chip-guest';
      badge.textContent = grant.access_until_ms
        ? formatExpiry(grant.access_until_ms)
        : t('acc.invites.activeBadge', null, 'Active invitation');
      head.append(who, badge);

      const picker = buildInviteFeaturePicker(grant.features || {});
      const checksRow = picker.el;

      const actions = document.createElement('div');
      actions.className = 'actions actions-compact';
      const saveBtn = document.createElement('button');
      saveBtn.type = 'button';
      saveBtn.className = 'sm';
      saveBtn.textContent = t('acc.invites.savePerms', null, 'Save permissions');
      saveBtn.disabled = !grant.invite_id;

      const leaveBtn = document.createElement('button');
      leaveBtn.type = 'button';
      leaveBtn.className = 'danger sm';
      leaveBtn.textContent = t('acc.invites.leave', null, 'Leave invitation');

      const confirmBtn = document.createElement('button');
      confirmBtn.type = 'button';
      confirmBtn.className = 'danger sm';
      confirmBtn.textContent = t('acc.invites.confirmLeave', null, 'Confirm leave');
      confirmBtn.hidden = true;

      const cancelLeaveBtn = document.createElement('button');
      cancelLeaveBtn.type = 'button';
      cancelLeaveBtn.className = 'sm';
      cancelLeaveBtn.textContent = t('common.cancel', null, 'Cancel');
      cancelLeaveBtn.hidden = true;

      const cardKey = grant.invite_id || agentId || '';
      const rowStatus = document.createElement('p');
      rowStatus.className = 'muted small';
      rowStatus.style.margin = '0';
      rowStatus.hidden = true;

      const persistedNotice = cardKey ? invitePendingNotices.get(cardKey) : null;
      if (persistedNotice) {
        rowStatus.className = 'banner banner-warn small';
        rowStatus.textContent = persistedNotice.text;
        rowStatus.hidden = false;
      } else if (grant.revocation_pending) {
        rowStatus.className = 'banner banner-warn small';
        rowStatus.textContent = t(
          'acc.invites.revocationPending',
          null,
          'Permission revocation is still pending local confirmation.',
        );
        rowStatus.hidden = false;
      }

      const runSavePermissions = async () => {
        const epoch = epochNow();
        const startKey = syncObservedIdentityKey();
        saveBtn.disabled = true;
        leaveBtn.disabled = true;
        rowStatus.className = 'muted small';
        rowStatus.hidden = false;
        rowStatus.textContent = t('acc.invites.saving', null, 'Saving permissions…');
        try {
          const res = await invoke('cmd_invite_features', {
            inviteId: grant.invite_id,
            features: picker.readString(),
            expectedRevision: Number(grant.features_revision || 0),
          });
          if (!isSameActiveAccount(epoch, startKey, null)) return;
          if (res && typeof res === 'object' && res.cleanup_pending === true && !res.enrollment_removed) {
            const msg =
              (typeof res.message === 'string' && res.message.trim()) ||
              t(
                'acc.invites.cleanupPending',
                null,
                'Server updated, but local cleanup is still pending. Retry or restart the service.',
              );
            if (cardKey) invitePendingNotices.set(cardKey, { kind: 'cleanup', text: msg });
            activePendingBannerText = msg;
            setBanner('account-error', msg);
            await refreshInvitations(true);
            return;
          }
          if (
            res &&
            typeof res === 'object' &&
            (res.reload_pending === true || res.revocation_pending === true)
          ) {
            const detail =
              (typeof res.reload_error === 'string' && res.reload_error.trim()) ||
              (typeof res.message === 'string' && res.message.trim()) ||
              t(
                'acc.invites.reloadPending',
                null,
                'Changes saved; waiting for the background service to reload.',
              );
            if (cardKey) invitePendingNotices.set(cardKey, { kind: 'reload', text: detail });
            activePendingBannerText = detail;
            setBanner('account-error', detail);
            await refreshInvitations(true);
            return;
          }
          if (cardKey) invitePendingNotices.delete(cardKey);
          if (invitePendingNotices.size === 0) {
            activePendingBannerText = '';
            setBanner('account-error', '');
          }
          setBanner('account-notice', t('acc.invites.saved', null, 'Permissions updated.'));
          await refreshInvitations(true);
        } catch (e) {
          if (isSameActiveAccount(epoch, startKey, null)) {
            rowStatus.className = 'banner banner-warn small';
            rowStatus.textContent = formatErr(e, 'invite_features');
          }
        } finally {
          if (isSameActiveAccount(epoch, startKey, null)) {
            saveBtn.disabled = !grant.invite_id;
            leaveBtn.disabled = false;
          }
        }
      };

      saveBtn.addEventListener('click', runSavePermissions);

      leaveBtn.addEventListener('click', () => {
        leaveBtn.hidden = true;
        confirmBtn.hidden = false;
        cancelLeaveBtn.hidden = false;
      });
      cancelLeaveBtn.addEventListener('click', () => {
        confirmBtn.hidden = true;
        cancelLeaveBtn.hidden = true;
        leaveBtn.hidden = false;
      });
      confirmBtn.addEventListener('click', async () => {
        const epoch = epochNow();
        const startKey = syncObservedIdentityKey();
        confirmBtn.disabled = true;
        cancelLeaveBtn.disabled = true;
        saveBtn.disabled = true;
        rowStatus.className = 'muted small';
        rowStatus.hidden = false;
        rowStatus.textContent = t('acc.invites.leaving', null, 'Leaving invitation…');
        try {
          const res = await invoke('cmd_leave', { inviteId: grant.invite_id || null });
          const resKey =
            res &&
            typeof res === 'object' &&
            res.snapshot &&
            typeof res.snapshot.identity_key === 'string' &&
            res.snapshot.identity_key
              ? res.snapshot.identity_key
              : null;
          if (!isSameActiveAccount(epoch, startKey, resKey)) return;
          if (res && typeof res === 'object' && res.reload_pending === true) {
            const detail =
              (typeof res.reload_error === 'string' && res.reload_error.trim()) ||
              t(
                'acc.invites.leaveReloadPending',
                null,
                'Left invitation; waiting for the background service to finish reloading.',
              );
            if (cardKey) invitePendingNotices.set(cardKey, { kind: 'reload', text: detail });
            activePendingBannerText = detail;
            setBanner('account-error', detail);
          } else {
            if (cardKey) invitePendingNotices.delete(cardKey);
            if (invitePendingNotices.size === 0) {
              activePendingBannerText = '';
              setBanner('account-error', '');
            }
            setBanner('account-notice', t('acc.invites.leftNotice', null, 'Left temporary invitation.'));
          }
          await refreshInvitations(true);
        } catch (e) {
          if (isSameActiveAccount(epoch, startKey, null)) {
            rowStatus.className = 'banner banner-warn small';
            rowStatus.textContent = formatErr(e, 'leave');
            confirmBtn.disabled = false;
            cancelLeaveBtn.disabled = false;
            saveBtn.disabled = !grant.invite_id;
          }
        }
      });

      actions.append(saveBtn, leaveBtn, confirmBtn, cancelLeaveBtn);
      if (persistedNotice && persistedNotice.kind === 'cleanup' && grant.invite_id) {
        const retryBtn = document.createElement('button');
        retryBtn.type = 'button';
        retryBtn.className = 'sm';
        retryBtn.textContent = t('acc.invites.retryCleanup', null, 'Retry');
        retryBtn.addEventListener('click', runSavePermissions);
        actions.appendChild(retryBtn);
      }
      card.append(head, checksRow, actions, rowStatus);
      list.appendChild(card);
    }
  }

  async function refreshInvitations(forceRepaint = false) {
    const epoch = epochNow();
    const myInvSeq = ++invLoadSeq;
    try {
      const inv = await invoke('cmd_invitations');
      if (epoch !== epochNow() || myInvSeq !== invLoadSeq) return;
      const nextInv = inv || { grants: [] };
      const nextSig = computeHeldGrantsSignature(nextInv);
      heldInvites = nextInv;
      if (forceRepaint || nextSig !== lastHeldGrantsSignature) {
        lastHeldGrantsSignature = nextSig;
        paintHeldInvitations();
      }
    } catch (_) {
      if (epoch !== epochNow() || myInvSeq !== invLoadSeq) return;
      heldInvites = { grants: [] };
      const emptySig = computeHeldGrantsSignature(heldInvites);
      if (forceRepaint || emptySig !== lastHeldGrantsSignature) {
        lastHeldGrantsSignature = emptySig;
        paintHeldInvitations();
      }
    }
  }

  async function refreshAll() {
    if (!isSignedInNow()) return;
    syncObservedIdentityKey();
    const epoch = epochNow();
    const myAllSeq = ++allLoadSeq;
    const myInvSeq = ++invLoadSeq;
    const btn = $('acc-refresh-btn');
    if (btn) btn.disabled = true;
    try {
      const [recRes, sentRes, ownedRes, invRes] = await Promise.all([
        invoke('cmd_received_device_shares').catch(() => ({ items: [] })),
        invoke('cmd_sent_device_shares').catch(() => ({ items: [] })),
        invoke('cmd_owned_account_devices').catch(() => ({ items: [] })),
        invoke('cmd_invitations').catch(() => ({ grants: [] })),
      ]);
      if (!isSignedInNow() || epoch !== epochNow()) return;
      if (myAllSeq === allLoadSeq) {
        receivedItems = Array.isArray(recRes && recRes.items) ? recRes.items : [];
        sentItems = Array.isArray(sentRes && sentRes.items) ? sentRes.items : [];
        ownedDevices = Array.isArray(ownedRes && ownedRes.items) ? ownedRes.items : [];
        ownedDevicesTruncated = Boolean(ownedRes && ownedRes.truncated);
        ownedDevicesTotal = Number((ownedRes && ownedRes.total) || ownedDevices.length);
        paintOwnedDeviceOptions();
        paintReceivedList();
        paintSentList();
      }
      if (myInvSeq === invLoadSeq) {
        const nextInv = invRes || { grants: [] };
        const nextSig = computeHeldGrantsSignature(nextInv);
        heldInvites = nextInv;
        if (nextSig !== lastHeldGrantsSignature || lastHeldGrantsSignature === null) {
          lastHeldGrantsSignature = nextSig;
          paintHeldInvitations();
        }
      }
    } finally {
      if (btn && myAllSeq === allLoadSeq) btn.disabled = false;
    }
  }

  function resetAccountView(ev) {
    const incomingKey =
      ev && typeof ev.identityKey === 'string' && ev.identityKey ? ev.identityKey : null;
    const sameAccountEpochBump = Boolean(
      ev &&
        ev.signedIn !== false &&
        ev.reason !== 'sign_out' &&
        lastIdentityKey &&
        incomingKey &&
        incomingKey === lastIdentityKey,
    );

    opEpoch += 1;
    allLoadSeq += 1;
    invLoadSeq += 1;
    joinPreviewSeq += 1;
    webOpenBusy = false;

    if (sameAccountEpochBump) {
      // Same-account epoch bump (e.g. `cmd_leave` / `cmd_invite_features` bumping
      // auth_epoch before returning a `reload_pending` or `cleanup_pending` outcome):
      // preserve invitation pending warnings across the epoch transition, while
      // restoring any transient UI controls invalidated by the sequence bumps.
      lastHeldGrantsSignature = null;
      setBanner('acc-join-msg', '');
      const previewBox = $('acc-join-preview-box');
      if (previewBox) {
        clearEl(previewBox);
        previewBox.hidden = true;
      }
      for (const id of [
        'account-sent',
        'account-received',
        'acc-share-advanced-web',
        'acc-refresh-btn',
        'acc-share-submit',
        'acc-join-preview-btn',
      ]) {
        const el = $(id);
        if (el) el.disabled = false;
      }
      if (activePendingBannerText) {
        setBanner('account-error', activePendingBannerText);
      }
      if (isViewActive() && isSignedInNow()) {
        void refreshInvitations(true);
      }
      return;
    }

    lastIdentityKey = incomingKey;
    activePendingBannerText = '';
    receivedItems = [];
    sentItems = [];
    ownedDevices = [];
    ownedDevicesTruncated = false;
    ownedDevicesTotal = 0;
    heldInvites = null;
    lastHeldGrantsSignature = null;
    invitePendingNotices.clear();
    clearFeedback();
    paintOwnedDeviceOptions();
    paintReceivedList();
    paintSentList();
    paintHeldInvitations();
    // Reset both sharing and invitation forms so account switches never carry
    // over previous recipients, durations, permissions, or invite codes.
    const recipInput = $('acc-share-recipient');
    if (recipInput) recipInput.value = '';
    const viewCb = $('acc-share-view');
    if (viewCb) viewCb.checked = true;
    const ctrlCb = $('acc-share-control');
    if (ctrlCb) ctrlCb.checked = false;
    const filesCb = $('acc-share-files');
    if (filesCb) filesCb.checked = false;
    const durSel = $('acc-share-duration');
    if (durSel) durSel.value = '86400';
    const shareDetails = $('acc-create-share-details');
    if (shareDetails) shareDetails.open = false;
    const joinInput = $('acc-join-code');
    if (joinInput) joinInput.value = '';
    const previewBox = $('acc-join-preview-box');
    if (previewBox) {
      clearEl(previewBox);
      previewBox.hidden = true;
    }
    for (const id of [
      'account-sent',
      'account-received',
      'acc-share-advanced-web',
      'acc-refresh-btn',
      'acc-share-submit',
      'acc-join-preview-btn',
    ]) {
      const el = $(id);
      if (el) el.disabled = false;
    }
  }

  // Open Web Sharing & Invitations console fallback buttons (`sent` / `received`)
  for (const [id, section] of [
    ['account-sent', 'sent'],
    ['acc-share-advanced-web', 'sent'],
    ['account-received', 'received'],
  ]) {
    const button = $(id);
    if (!button) continue;
    button.addEventListener('click', async () => {
      if (webOpenBusy || !isSignedInNow()) return;
      const epoch = epochNow();
      const myOp = ++opEpoch;
      webOpenBusy = true;
      button.disabled = true;
      setBanner('account-error', '');
      try {
        await invoke('cmd_open_account', { section });
      } catch (e) {
        if (!isSignedInNow() || epoch !== epochNow() || myOp !== opEpoch) return;
        setBanner('account-error', formatErr(e, 'open_account'));
      } finally {
        if (epoch === epochNow() && myOp === opEpoch) {
          webOpenBusy = false;
          button.disabled = false;
        }
      }
    });
  }

  const refreshBtn = $('acc-refresh-btn');
  if (refreshBtn) {
    refreshBtn.addEventListener('click', () => {
      clearFeedback();
      void refreshAll();
    });
  }

  const shareControlCb = $('acc-share-control');
  const shareViewCb = $('acc-share-view');
  if (shareControlCb && shareViewCb) {
    shareControlCb.addEventListener('change', () => {
      if (shareControlCb.checked) shareViewCb.checked = true;
    });
    shareViewCb.addEventListener('change', () => {
      if (!shareViewCb.checked) shareControlCb.checked = false;
    });
  }

  const shareForm = $('acc-share-form');
  if (shareForm) {
    shareForm.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      if (!isSignedInNow()) return;
      const epoch = epochNow();
      const deviceId = (($('acc-share-device') && $('acc-share-device').value) || '').trim();
      const recipient = (($('acc-share-recipient') && $('acc-share-recipient').value) || '').trim();
      const desktopView = Boolean($('acc-share-view') && $('acc-share-view').checked);
      const desktopControl = Boolean($('acc-share-control') && $('acc-share-control').checked);
      const files = Boolean($('acc-share-files') && $('acc-share-files').checked);
      const durVal = (($('acc-share-duration') && $('acc-share-duration').value) || '86400').trim();
      const permanent = durVal === 'permanent';
      const expiresInSecs = permanent ? null : parseInt(durVal, 10) || 86400;

      if (!deviceId) {
        setBanner('acc-share-form-msg', t('acc.shareForm.errDevice', null, 'Select one of your devices first.'));
        return;
      }
      if (!recipient) {
        setBanner('acc-share-form-msg', t('acc.shareForm.errRecipient', null, 'Enter a recipient email or username.'));
        return;
      }
      if (!desktopView && !desktopControl && !files) {
        setBanner('acc-share-form-msg', t('acc.shareForm.errPerms', null, 'Select at least one permission.'));
        return;
      }

      const submitBtn = $('acc-share-submit');
      if (submitBtn) submitBtn.disabled = true;
      setBanner('acc-share-form-msg', t('acc.shareForm.creating', null, 'Creating share…'));
      setBanner('account-error', '');
      try {
        await invoke('cmd_create_device_share', {
          deviceId,
          recipient,
          desktopView: desktopView || desktopControl,
          desktopControl,
          files,
          expiresInSecs,
          permanent,
        });
        if (epoch !== epochNow()) return;
        if ($('acc-share-recipient')) $('acc-share-recipient').value = '';
        setBanner('acc-share-form-msg', '');
        setBanner('account-notice', t('acc.shareForm.createdNotice', { recipient }, 'Device shared with ' + recipient + '.'));
        await refreshAll();
      } catch (e) {
        if (epoch === epochNow()) {
          setBanner('acc-share-form-msg', formatErr(e, 'create_device_share'));
        }
      } finally {
        if (submitBtn && epoch === epochNow()) submitBtn.disabled = false;
      }
    });
  }

  const joinForm = $('acc-join-form');
  if (joinForm) {
    joinForm.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const epoch = epochNow();
      const input = $('acc-join-code');
      const previewBtn = $('acc-join-preview-btn');
      const box = $('acc-join-preview-box');
      const code = ((input && input.value) || '').trim();
      if (!code) {
        setBanner('acc-join-msg', t('acc.invites.enterCode', null, 'Enter an invitation code first.'));
        return;
      }
      const myPreviewSeq = ++joinPreviewSeq;
      if (previewBtn) previewBtn.disabled = true;
      setBanner('acc-join-msg', t('acc.invites.checking', null, 'Checking invitation…'));
      if (box) {
        clearEl(box);
        box.hidden = true;
      }
      try {
        const preview = await invoke('cmd_join_preview', { code });
        if (epoch !== epochNow() || myPreviewSeq !== joinPreviewSeq) return;
        if (!preview || !preview.features_supported) {
          if (previewBtn) previewBtn.disabled = false;
          setBanner(
            'acc-join-msg',
            t(
              'acc.invites.unsupportedServer',
              null,
              'Update the server first: it cannot enforce selected invitation features.',
            ),
          );
          return;
        }
        setBanner('acc-join-msg', '');
        if (!box) return;
        const orgName = (preview.org || preview.from || preview.inviter) || code;
        const p = document.createElement('p');
        p.style.margin = '0 0 8px';
        const untilSuffix = preview.access_until_ms
          ? ' (' + formatExpiry(preview.access_until_ms) + ')'
          : '';
        p.textContent =
          t(
            'acc.invites.previewText',
            { org: orgName },
            'Accept temporary invitation from "' + orgName + '"?',
          ) + untilSuffix;
        const picker = buildInviteFeaturePicker(null);
        const row = document.createElement('div');
        row.className = 'actions actions-compact';
        row.style.marginTop = '8px';
        const acceptBtn = document.createElement('button');
        acceptBtn.type = 'button';
        acceptBtn.className = 'primary sm';
        acceptBtn.textContent = t('acc.invites.acceptBtn', null, 'Accept & Join');
        const cancelBtn = document.createElement('button');
        cancelBtn.type = 'button';
        cancelBtn.className = 'sm';
        cancelBtn.textContent = t('common.cancel', null, 'Cancel');

        const resetPreview = () => {
          clearEl(box);
          box.hidden = true;
          if (previewBtn) previewBtn.disabled = false;
        };
        cancelBtn.addEventListener('click', resetPreview);
        acceptBtn.addEventListener('click', async () => {
          acceptBtn.disabled = true;
          cancelBtn.disabled = true;
          try {
            await invoke('cmd_join', {
              code,
              deviceName: '',
              features: picker.readString(),
              server: preview.server || null,
            });
            if (epoch !== epochNow() || myPreviewSeq !== joinPreviewSeq) return;
            resetPreview();
            if (input) input.value = '';
            setBanner('account-notice', t('acc.invites.joinedNotice', { org: orgName }, 'Joined invitation for ' + orgName + '.'));
            await refreshInvitations();
          } catch (err) {
            if (epoch === epochNow() && myPreviewSeq === joinPreviewSeq) {
              resetPreview();
              setBanner('acc-join-msg', formatErr(err, 'join'));
            }
          }
        });
        row.append(acceptBtn, cancelBtn);
        box.append(p, picker.el, row);
        box.hidden = false;
      } catch (e) {
        if (epoch === epochNow() && myPreviewSeq === joinPreviewSeq) {
          if (previewBtn) previewBtn.disabled = false;
          setBanner('acc-join-msg', formatErr(e, 'join_preview'));
        }
      }
    });
  }

  if (R.on) {
    R.on('identityReset', resetAccountView);
    R.on('status', () => {
      if (isViewActive() && isSignedInNow()) void refreshInvitations();
    });
  }

  document.addEventListener('meshharbor:view', (ev) => {
    clearFeedback();
    const view = ev && ev.detail ? ev.detail.view || ev.detail : null;
    if (view === 'account' || isViewActive()) {
      void refreshAll();
    }
  });

  document.addEventListener('meshharbor:lang', () => {
    paintOwnedDeviceOptions();
    paintReceivedList();
    paintSentList();
    paintHeldInvitations();
  });

  window.MeshHarborAccount = {
    refreshAll,
    reset: resetAccountView,
    getState: () => ({
      received: receivedItems,
      sent: sentItems,
      ownedDevices,
      heldInvites,
    }),
  };
})();
