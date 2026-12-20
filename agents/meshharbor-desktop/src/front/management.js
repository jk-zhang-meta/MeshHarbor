// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
// Local, explicit consent only. The native side verifies the exact enrollment
// and retains the proof for an operator-approved request in memory.
(function () {
  'use strict';
  const { $, invoke, get, on, appMode, currentView, fmtLocaleDateTime } = window.MeshHarbor;
  const t = (key, params) => window.MeshHarborI18n.t(key, params);
  function noticeFor(error) {
    const parsed = window.MeshHarbor.parseGuiError(error);
    if (parsed?.operation === 'management' && parsed.code === 'ADMIN_REQUIRED') return 'mg.requiresSystem';
    if (parsed?.operation === 'management_restart' && parsed.code === 'SERVICE_BUSY') return 'mg.restartPending';
    return '';
  }
  const text = value => typeof value === 'string' && value.trim() &&
    !/[\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069]/.test(value);

  function destination(item) {
    if (!item || ![item.server_url, item.device_name, item.operator, item.revision].every(text)) return false;
    try {
      if (!window.MeshHarbor.validateDefaultServerUrl(item.server_url).ok) return false;
      const url = new URL(item.server_url);
      return url.protocol === 'https:' || (url.protocol === 'http:' && ['127.0.0.1', '[::1]'].includes(url.hostname));
    } catch (_) { return false; }
  }

  function verifiedStatus(snapshot) {
    const rows = snapshot && snapshot.enrollments;
    const unavailable = snapshot?.unavailable_count === undefined ? 0 : snapshot.unavailable_count;
    if (!Number.isSafeInteger(unavailable) || unavailable < 0) throw new Error();
    if (!Array.isArray(rows) || !rows.every(row => destination(row) &&
      text(row.agent_id) && text(row.tenant_id) && ['invite', 'account', 'managed'].includes(row.kind) &&
      typeof row.active === 'boolean' && typeof row.can_enable === 'boolean' &&
      typeof row.can_withdraw === 'boolean' && typeof row.cleanup_pending === 'boolean')) throw new Error();
    return { rows, unavailable };
  }

  function element(tag, style, label) {
    const node = document.createElement(tag);
    if (style) node.className = style;
    if (label) node.textContent = label;
    return node;
  }

  function identity(item, title, requestId) {
    const section = element('section', 'mg-enrollment');
    const heading = element('div', 'card-title-row');
    heading.append(element('strong', '', t(title)));
    if (item.kind) {
      const status = item.cleanup_pending ? 'mg.cleanupPending' : item.active ? 'mg.active' :
        item.can_withdraw ? 'mg.suspended' : 'mg.inactive';
      heading.append(element('span', item.active ? 'chip chip-ok' : 'chip chip-muted',
        t(status)));
    }
    const fields = element('dl', 'mg-identity small');
    function field(key, value) {
      const dd = element('dd');
      dd.append(element('bdi', '', value));
      fields.append(element('dt', '', t(key)), dd);
    }
    field('mg.device', item.device_name);
    field('mg.operator', item.operator);
    field('mg.server', item.server_url);
    if (typeof requestId === 'string' && /^[0-9a-f]{24}$/.test(requestId)) {
      field('mg.requestId', requestId.match(/.{6}/g).join('-'));
    }
    if (item.kind) {
      field('mg.tenant', item.tenant_id);
      field('mg.agent', item.agent_id);
    }
    section.append(heading, fields);
    return section;
  }

  document.addEventListener('DOMContentLoaded', () => {
    const card = $('ov-management'), list = $('mg-list'), feedback = $('mg-feedback'), refresh = $('mg-refresh');
    if (!card) return;
    let generation = 0, statusRevision = 0, busy = false, pending = null, timer = null;
    const visible = () => !document.hidden && document.visibilityState !== 'hidden' &&
      currentView() === 'overview' && appMode() !== 'booting';
    const standby = () => {
      const status = get('status');
      return appMode() === 'idle' && !get('auth')?.signed_in &&
        !status?.has_invitations && !status?.enrolled && !status?.personal_enrolled;
    };
    const same = (a, b) => a.agent_id === b.agent_id && a.tenant_id === b.tenant_id && a.server_url === b.server_url;

    function message(key, params) {
      feedback.hidden = !key;
      feedback.textContent = key ? t(key, params) : '';
    }

    function reset(key, loading = false) {
      ++generation;
      list.replaceChildren();
      busy = loading;
      refresh.disabled = loading || !!pending;
      card.hidden = false;
      message(key);
      return generation;
    }

    function button(action, key, style, fn) {
      const el = element('button', style, t(key));
      const own = generation;
      el.type = 'button';
      el.dataset.action = action;
      el.addEventListener('click', () => {
        if (own === generation && visible() && !el.disabled) void fn();
      });
      return el;
    }

    function consent(section, item, submit) {
      const check = element('input');
      check.type = 'checkbox';
      check.checked = false;
      check.autocomplete = 'off';
      check.setAttribute('aria-describedby', 'mg-scope');
      const label = element('label', 'mg-ack');
      label.append(check, element('span', '', t('mg.ack')));
      const action = item.kind ? 'enable' : 'request';
      const allow = button(action, item.kind ? 'mg.enable' : 'mg.request', 'primary', () => {
        if (check.checked) return submit();
      });
      allow.disabled = true;
      check.addEventListener('change', () => { allow.disabled = !check.checked; });
      const actions = element('div', 'actions');
      actions.append(button('back', 'common.cancel', '', () => load()), allow);
      section.append(label, actions);
      check.focus();
    }

    function show(snapshot, notice, review) {
      const { rows, unavailable } = snapshot;
      reset(notice);
      if (unavailable) {
        list.append(element('p', 'small status-note', t('mg.partial', { count: unavailable })));
        if (!rows.length) return;
      }
      if (!rows.length) {
        if (!standby()) return message('mg.unavailable');
        list.append(button('offer', 'mg.offer', 'secondary', preview));
        return;
      }
      for (const item of rows) {
        const section = identity(item, 'mg.' + item.kind);
        list.append(section);
        const actions = element('div', 'actions');
        if (item.cleanup_pending) {
          section.append(element('p', 'small status-note', t('mg.cleanupHelp')));
          actions.append(button('retry-withdraw', 'mg.retryWithdrawal', 'danger', () => change(item, false)));
        } else if (item.active || item.can_withdraw) {
          if (!item.active) section.append(element('p', 'small status-note', t('mg.suspendedHelp')));
          section.append(element('p', 'small status-note', t('mg.withdraw')));
          if (item.kind === 'managed') section.append(element('p', 'small status-note', t('mg.managedExit')));
          actions.append(button('revoke', 'mg.revoke', 'danger', () => change(item, false)));
        } else if (!item.can_enable) {
          actions.append(element('span', 'small muted', t('mg.blocked')));
        } else if (item === review) {
          consent(section, item, () => change(item, true));
          continue;
        } else {
          actions.append(button('review', 'mg.review', 'secondary', () => show(snapshot, '', item)));
        }
        section.append(actions);
      }
    }

    // A change to any enrollment invalidates the whole snapshot, including
    // the one returned by a write. Coalesce events into a read only.
    function staleReply(own, started, notice) {
      if (own !== generation) return true;
      if (started === statusRevision) return false;
      busy = false;
      if (visible()) void load(notice);
      else invalidate();
      return true;
    }

    async function load(notice) {
      if (!visible() || pending || busy) return;
      const own = reset('mg.loading', true);
      const started = statusRevision;
      try {
        const snapshot = verifiedStatus(await invoke('cmd_management_status'));
        if (!staleReply(own, started, notice)) show(snapshot, notice);
      } catch (error) {
        if (!staleReply(own, started, notice)) reset(noticeFor(error) || 'mg.unavailable');
      }
    }

    async function change(item, enabled) {
      const own = reset('mg.saving', true);
      const started = statusRevision;
      try {
        const snapshot = verifiedStatus(await invoke('cmd_set_management', {
          agentId: item.agent_id, tenantId: item.tenant_id, serverUrl: item.server_url,
          revision: item.revision, enabled,
        }));
        if (staleReply(own, started)) return;
        const current = snapshot.rows.find(row => same(row, item));
        // Only a management-only enrollment can disappear on revocation.
        if (current ? current.active !== enabled || current.cleanup_pending || (!enabled && current.can_withdraw)
          : enabled || item.kind !== 'managed') throw new Error();
        show(snapshot, enabled ? 'mg.enabled' : 'mg.revoked');
      } catch (error) {
        const notice = noticeFor(error);
        if (staleReply(own, started, notice || 'mg.failed')) return;
        if (notice) return reset(notice);
        reset('mg.failed');
        // A lost acknowledgement may leave cleanup pending. Re-read the
        // state, but never send another withdrawal without a new click.
        if (!enabled) await load('mg.failed');
      }
    }

    async function preview() {
      if (!standby()) return load();
      const own = reset('mg.loading', true);
      try {
        const target = await invoke('cmd_management_offer');
        if (own !== generation) return;
        if (!standby() || !destination(target) || target.kind) throw new Error();
        reset();
        const section = identity(target, 'mg.reviewOffer');
        section.append(element('p', 'small status-note', t('mg.standalone')));
        list.append(section);
        consent(section, target, () => request(target));
      } catch (_) {
        if (own === generation) reset('mg.unavailable');
      }
    }

    function clearRequest() {
      clearTimeout(timer);
      if (!pending) return;
      clearTimeout(pending.expiry);
      pending = null;
      window.MeshHarbor.setLifecycleLease('login_interactive', false, 'management');
    }

    function finish(state) {
      clearRequest();
      reset('mg.' + state);
      if (state === 'enrolled') {
        const api = window.MeshHarbor;
        void Promise.allSettled([api.refreshAccountState(), api.refreshStatus(), api.refreshDeviceView()]);
      }
      void load('mg.' + state);
    }

    function schedule() {
      clearTimeout(timer);
      // After a cancellation attempt only allow an explicit retry or local expiry.
      // An automatic poll could otherwise consume an approval the user declined.
      if (!pending || !visible() || pending.checking || pending.cancelling || pending.paused) return;
      if (pending.deadline <= Date.now()) return finish('expired');
      timer = setTimeout(() => {
        if (!pending || !visible()) return;
        if (pending.deadline <= Date.now()) return finish('expired');
        if (!pending.cancelling) void check(false);
      }, 3000);
    }

    function waiting(note) {
      reset();
      message(note, { date: fmtLocaleDateTime(pending.deadline) });
      const section = identity(pending.target, 'mg.reviewOffer', pending.id);
      const actions = element('div', 'actions');
      if (pending.paused && !pending.cancelling) {
        actions.append(button('retry', 'mg.retry', 'secondary', () => check(false)));
      }
      actions.append(button('cancel', 'mg.cancel', 'danger', () => check(true)));
      section.append(actions);
      list.append(section);
      schedule();
    }

    async function check(cancel) {
      clearTimeout(timer);
      const entry = pending;
      if (!entry || (!cancel && (entry.cancelling || entry.checking))) return;
      if (!cancel && entry.deadline <= Date.now()) return finish('expired');
      entry.checking = true;
      if (cancel) {
        entry.cancelling = true;
        reset('mg.cancelPending', true);
      } else if (entry.paused) {
        entry.paused = false;
        waiting('mg.waiting');
      }
      const own = generation;
      let state, notice;
      try {
        const cmd = cancel ? 'cmd_cancel_management' : 'cmd_poll_management';
        state = (await invoke(cmd, { requestId: entry.id }))?.state;
      } catch (error) { notice = noticeFor(error); }
      if (entry !== pending || own !== generation) return;
      entry.checking = false;
      if (notice === 'mg.restartPending') {
        // The service has already committed. The application cannot be cancelled.
        clearRequest();
        return reset(notice);
      }
      if (['enrolled', 'cancelled', 'expired', 'rejected'].includes(state)) return finish(state);
      if (entry.deadline <= Date.now()) return finish(state === 'waiting' ? 'expired' : 'failed');
      if (cancel || state !== 'waiting') {
        entry.paused = true;
        entry.pauseNote = cancel ? 'mg.cancelFailed' : notice || 'mg.paused';
        return waiting(entry.pauseNote);
      }
      message('mg.waiting', { date: fmtLocaleDateTime(entry.deadline) });
      schedule();
    }

    async function request(target) {
      if (!standby()) return load();
      const own = reset('mg.saving', true);
      try {
        const result = await invoke('cmd_request_management', {
          serverUrl: target.server_url, revision: target.revision, deviceName: target.device_name,
        });
        if (own !== generation) return;
        const deadline = Date.parse(result?.expires_at);
        if (!text(result?.request_id) || !text(result?.expires_at) || !Number.isFinite(deadline)) throw new Error();
        if (deadline <= Date.now()) return finish('expired');
        const entry = { id: result.request_id, target, deadline, checking: false, cancelling: false, paused: false };
        pending = entry;
        // The service may have committed before expiry and still be restarting.
        // Let the in-flight command report that decision before retiring the UI.
        entry.expiry = setTimeout(() => {
          if (entry === pending && !entry.checking) finish('expired');
        }, deadline - Date.now());
        window.MeshHarbor.setLifecycleLease('login_interactive', true, 'management');
        waiting('mg.waiting');
      } catch (_) {
        if (own === generation) reset('mg.failed');
      }
    }

    function invalidate() {
      clearRequest();
      reset();
      card.hidden = true;
    }
    function revisit() {
      if (pending) {
        schedule();
      } else if (visible()) {
        void load();
      } else if (!busy) {
        invalidate();
      }
    }
    refresh.addEventListener('click', () => load());
    on('identityReset', invalidate);
    on('auth', () => { if (card.hidden) void load(); });
    on('status', () => { if (card.hidden) void load(); });
    document.addEventListener('meshharbor:view', revisit);
    document.addEventListener('visibilitychange', revisit);
    document.addEventListener('meshharbor:default-server', () => {
      if (!pending) revisit();
    });
    document.addEventListener('meshharbor:lang', () => {
      if (pending && !pending.checking) waiting(pending.paused ? pending.pauseNote : 'mg.waiting');
      else if (!pending) revisit();
    });
    document.addEventListener('meshharbor:daemon-events', event => {
      if (event.detail?.config || event.detail?.reconnected) {
        ++statusRevision;
        void load();
      }
    });
    void load();
  });
})();
