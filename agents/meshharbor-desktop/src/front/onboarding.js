// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
/*
 * Onboarding & Temporary Access view:
 *   - Sign in with your MeshHarbor account (device login)
 *   - Join with an 8-digit invite code: smart paste/format → honest preview →
 *     grouped permission presets → real 4-stage connection verification with
 *     one-click service recovery if the background daemon failed to start.
 *   - Active invitations held by this device: live status pills, countdowns,
 *     compact permission summary chips, collapsible editor, and safe two-step
 *     leave confirmation (also targeted by tray deep-links).
 *   - Token enrollment / re-enrollment for scripted admin flows.
 *
 * All dynamic content is built with createElement/textContent (never innerHTML).
 */
(function () {
  'use strict';
  const { $, invoke, on, get, navigate, currentQuery, refreshStatus } = window.MeshHarbor;
  const t = (key, params, fallback) =>
    window.MeshHarborI18n ? window.MeshHarborI18n.t(key, params) : fallback;

  const FEATURE_GROUPS = [
    {
      key: 'screen',
      titleKey: 'ob.feat.groupScreen',
      fallbackTitle: 'Screen & control',
      items: [
        { name: 'desktop_view', labelKey: 'ob.feat.desktop_view', fallback: 'View screen' },
        { name: 'desktop_control', labelKey: 'ob.feat.desktop_control', fallback: 'Control keyboard and mouse', requires: 'desktop_view' },
        { name: 'clipboard', labelKey: 'ob.feat.clipboard', fallback: 'Clipboard', requires: 'desktop_view' },
      ],
    },
    {
      key: 'files',
      titleKey: 'ob.feat.groupFiles',
      fallbackTitle: 'Files',
      items: [
        { name: 'files', labelKey: 'ob.feat.files', fallback: 'Read and write files' },
      ],
    },
    {
      key: 'shell',
      titleKey: 'ob.feat.groupShell',
      fallbackTitle: 'Terminal & commands',
      items: [
        { name: 'ssh', labelKey: 'ob.feat.ssh', fallback: 'SSH shell', riskKey: 'ob.feat.riskSystem', riskFallback: 'System rights' },
        { name: 'exec', labelKey: 'ob.feat.exec', fallback: 'Run commands', riskKey: 'ob.feat.riskSystem', riskFallback: 'System rights' },
      ],
    },
    {
      key: 'network',
      titleKey: 'ob.feat.groupNetwork',
      fallbackTitle: 'Network & RDP',
      items: [
        { name: 'rdp', labelKey: 'ob.feat.rdp', fallback: 'Remote Desktop (RDP)' },
        { name: 'network', labelKey: 'ob.feat.network', fallback: 'Network services', riskKey: 'ob.feat.riskNetwork', riskFallback: 'Includes system ports' },
      ],
    },
  ];

  const ALL_FEATURES = FEATURE_GROUPS.flatMap((g) => g.items.map((i) => i.name));

  const PRESETS = [
    {
      id: 'view',
      labelKey: 'ob.feat.presetView',
      fallback: 'View only',
      enabled: ['desktop_view'],
    },
    {
      id: 'support',
      labelKey: 'ob.feat.presetSupport',
      fallback: 'Remote support',
      enabled: ['desktop_view', 'desktop_control', 'clipboard', 'files'],
    },
    {
      id: 'full',
      labelKey: 'ob.feat.presetFull',
      fallback: 'Full access',
      enabled: ALL_FEATURES,
    },
    {
      id: 'none',
      labelKey: 'ob.feat.presetNone',
      fallback: 'None',
      enabled: [],
    },
  ];

  function featureShortLabel(name) {
    for (const g of FEATURE_GROUPS) {
      for (const item of g.items) {
        if (item.name === name) return t(item.labelKey, null, item.fallback);
      }
    }
    return name;
  }

  function fmtRemaining(untilMs) {
    const secs = Math.max(0, Math.floor((untilMs - Date.now()) / 1000));
    if (secs <= 0) return t('ob.time.expired', null, 'Expired');
    const d = Math.floor(secs / 86400);
    const h = Math.floor((secs % 86400) / 3600);
    const m = Math.floor((secs % 3600) / 60);
    if (d >= 1) return t('ob.time.dh', { d, h }, d + 'd ' + h + 'h');
    if (h >= 1) return t('ob.time.hm', { h, m }, h + 'h ' + m + 'm');
    return t('ob.time.m', { m: Math.max(m, 1) }, Math.max(m, 1) + 'm');
  }

  /**
   * Extract a single 8-digit invite code from raw input (handles `12345678`,
   * `1234-5678`, `1234 5678`, `mh join 1234-5678`, or pasted invite text).
   * Returns `{ code, ambiguous }` where `code` is formatted `XXXX-XXXX` or `null`.
   */
  function extractInviteCode(raw) {
    const text = String(raw || '').trim();
    const compact = text.replace(/[-\s]/g, '');
    if (/^\d{8}$/.test(compact)) {
      return { code: compact.slice(0, 4) + '-' + compact.slice(4), ambiguous: false };
    }
    const matches = new Set();
    const re = /(?<!\d)(\d{4})[-\s]?(\d{4})(?!\d)/g;
    let m;
    while ((m = re.exec(text)) !== null) {
      matches.add(m[1] + '-' + m[2]);
    }
    if (matches.size === 1) {
      return { code: [...matches][0], ambiguous: false };
    }
    if (matches.size > 1) {
      return { code: null, ambiguous: true };
    }
    return { code: null, ambiguous: false };
  }

  function formatTypedCode(raw) {
    const text = String(raw || '');
    // If the user pasted a multi-word sentence/command, extract the 8-digit code cleanly.
    if (/[a-zA-Z\u4e00-\u9fff]/.test(text)) {
      const parsed = extractInviteCode(text);
      if (parsed.code) return parsed.code;
      return text;
    }
    const digits = text.replace(/\D/g, '').slice(0, 8);
    if (digits.length > 4) return digits.slice(0, 4) + '-' + digits.slice(4);
    return digits;
  }

  function featurePicker(parent, initial) {
    const wrap = document.createElement('div');
    wrap.className = 'inv-feat-picker';

    const presetRow = document.createElement('div');
    presetRow.className = 'inv-preset-row';
    const presetLabel = document.createElement('span');
    presetLabel.className = 'muted small';
    presetLabel.textContent = t('ob.feat.presetsLabel', null, 'Quick preset:');
    presetRow.appendChild(presetLabel);

    const inputs = {};
    const sync = () => {
      for (const name of ['desktop_control', 'clipboard']) {
        if (!inputs[name] || !inputs.desktop_view) continue;
        inputs[name].disabled = !inputs.desktop_view.checked;
        if (!inputs.desktop_view.checked) inputs[name].checked = false;
      }
    };

    for (const preset of PRESETS) {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'sm inv-preset-btn';
      btn.textContent = t(preset.labelKey, null, preset.fallback);
      btn.addEventListener('click', () => {
        const set = new Set(preset.enabled);
        for (const name of ALL_FEATURES) {
          if (inputs[name]) inputs[name].checked = set.has(name);
        }
        sync();
      });
      presetRow.appendChild(btn);
    }
    wrap.appendChild(presetRow);

    const grid = document.createElement('div');
    grid.className = 'inv-feat-grid';
    for (const group of FEATURE_GROUPS) {
      const box = document.createElement('fieldset');
      box.className = 'inv-feat-group';
      const legend = document.createElement('legend');
      legend.textContent = t(group.titleKey, null, group.fallbackTitle);
      box.appendChild(legend);
      for (const item of group.items) {
        const row = document.createElement('label');
        row.className = 'inv-feat-row';
        const input = document.createElement('input');
        input.type = 'checkbox';
        // Default for new invite: Remote support (view+control+clipboard+files)
        // when `initial === null` — or exact booleans when editing existing grant.
        input.checked =
          initial === null
            ? ['desktop_view', 'desktop_control', 'clipboard', 'files'].includes(item.name)
            : initial[item.name] === true;
        inputs[item.name] = input;
        const txt = document.createElement('span');
        txt.textContent = t(item.labelKey, null, item.fallback);
        row.append(input, txt);
        if (item.riskKey) {
          const badge = document.createElement('span');
          badge.className = 'chip chip-warn inv-risk-chip';
          badge.textContent = t(item.riskKey, null, item.riskFallback);
          row.appendChild(badge);
        }
        box.appendChild(row);
      }
      grid.appendChild(box);
    }
    wrap.appendChild(grid);

    if (inputs.desktop_view) {
      inputs.desktop_view.addEventListener('change', sync);
    }
    sync();

    const warning = document.createElement('p');
    warning.className = 'muted small inv-feat-note';
    warning.textContent = t(
      'ob.feat.warning',
      null,
      'SSH and commands may run with system privileges; Network access can reach system SSH/RDP ports. Local OFF switches, admin policies and OS permissions still apply. You can narrow or leave at any time.',
    );
    wrap.appendChild(warning);
    parent.appendChild(wrap);

    return () =>
      ALL_FEATURES.filter((name) => inputs[name] && inputs[name].checked).join(',') || 'none';
  }

  let invitesSeq = 0;
  let pendingLeaveHighlight = null;
  let progressPollTimer = null;
  let progressPollGen = 0;

  function stopProgressPoll() {
    progressPollGen += 1;
    if (progressPollTimer) {
      clearTimeout(progressPollTimer);
      progressPollTimer = null;
    }
  }

  function showJoinFeedback(tone, text) {
    const el = $('join-feedback');
    if (!el) {
      showError(text);
      return;
    }
    if (!text) {
      el.hidden = true;
      el.textContent = '';
      return;
    }
    el.hidden = false;
    el.className = 'banner' + (tone ? ' banner-' + tone : '');
    el.textContent = text;
  }

  function renderFeatureChips(parent, features) {
    const row = document.createElement('div');
    row.className = 'inv-chips';
    if (!features) {
      const c = document.createElement('span');
      c.className = 'chip chip-muted';
      c.textContent = t('ob.held.legacyShort', null, 'Legacy scope (unspecified)');
      row.appendChild(c);
      parent.appendChild(row);
      return;
    }
    const enabled = ALL_FEATURES.filter((k) => features[k] === true);
    if (!enabled.length) {
      const c = document.createElement('span');
      c.className = 'chip chip-muted';
      c.textContent = t('ob.held.noFeatures', null, 'No features shared');
      row.appendChild(c);
    } else {
      for (const name of enabled) {
        const c = document.createElement('span');
        const risky = name === 'ssh' || name === 'exec' || name === 'network';
        c.className = 'chip ' + (risky ? 'chip-warn' : 'chip-muted');
        c.textContent = featureShortLabel(name);
        row.appendChild(c);
      }
    }
    parent.appendChild(row);
  }

  function grantLiveBadge(grant) {
    const dv = get ? get('deviceView') : null;
    const st = dv && dv.available ? dv.status : null;
    const orgs = (st && Array.isArray(st.orgs)) ? st.orgs : [];
    const connected = Boolean(
      st && (st.connected || orgs.some((o) => o && o.temporary && o.connected)),
    );
    if (grant.revocation_pending) {
      return { cls: 'chip-warn', text: t('ob.held.stateRevoking', null, 'Cleanup pending') };
    }
    if (!dv || !dv.available) {
      return { cls: 'chip-err', text: t('ob.held.stateServiceOff', null, 'Service offline') };
    }
    if (!connected) {
      return { cls: 'chip-warn', text: t('ob.held.stateConnecting', null, 'Connecting…') };
    }
    const leftMs = grant.access_until_ms - Date.now();
    if (leftMs <= 0) {
      return { cls: 'chip-muted', text: t('ob.time.expired', null, 'Expired') };
    }
    if (leftMs < 3600_000) {
      return { cls: 'chip-warn', text: t('ob.held.stateExpiring', null, 'Expiring soon') };
    }
    return { cls: 'chip-ok', text: t('ob.held.stateOnline', null, 'Online') };
  }

  async function refreshInvitations() {
    const target = $('held-invitations');
    if (!target) return;
    const seq = ++invitesSeq;
    try {
      const held = await invoke('cmd_invitations');
      if (seq !== invitesSeq) return;
      target.replaceChildren();
      if (!held || !held.grants.length) {
        const empty = document.createElement('p');
        empty.className = 'muted small';
        empty.textContent = t('ob.held.none', null, 'No invitation is recorded on this device.');
        target.appendChild(empty);
        return;
      }
      for (const [, grant] of held.grants) {
        const card = document.createElement('div');
        card.className = 'inv-held-card';
        if (grant.invite_id) card.dataset.inviteId = grant.invite_id;

        const head = document.createElement('div');
        head.className = 'card-title-row';
        const title = document.createElement('strong');
        const who = grant.inviter && grant.org
          ? grant.inviter + ' (' + grant.org + ')'
          : grant.inviter || grant.org || t('ob.held.fallbackTitle', null, 'Invitation');
        title.textContent = who;
        const badgeInfo = grantLiveBadge(grant);
        const badge = document.createElement('span');
        badge.className = 'chip ' + badgeInfo.cls;
        badge.textContent = badgeInfo.text;
        head.append(title, badge);
        card.appendChild(head);

        const meta = document.createElement('p');
        meta.className = 'muted small inv-held-meta';
        const when = new Date(grant.access_until_ms).toLocaleString();
        const left = fmtRemaining(grant.access_until_ms);
        meta.textContent = t(
          'ob.held.untilMeta',
          { left, when },
          left + ' left · until ' + when,
        );
        card.appendChild(meta);

        renderFeatureChips(card, grant.features);

        if (grant.revocation_pending) {
          const pending = document.createElement('div');
          pending.className = 'banner banner-warn small';
          pending.textContent = t(
            'ob.held.revocationPending',
            null,
            'New permissions are saved, but closing existing SSH / command sessions is not confirmed yet. Retry cleanup below.',
          );
          card.appendChild(pending);
        }

        if (!grant.features) {
          const note = document.createElement('p');
          note.className = 'muted small';
          note.textContent = t(
            'ob.held.legacyNote',
            null,
            'Legacy invitation: its prior feature scope was not recorded. Open "Edit permissions" to set an explicit scope.',
          );
          card.appendChild(note);
        }

        // Collapsible permission editor (open by default if revocation is pending).
        const editorWrap = document.createElement('div');
        editorWrap.className = 'inv-editor-drawer';
        editorWrap.hidden = !grant.revocation_pending;

        const editorHint = document.createElement('p');
        editorHint.className = 'muted small';
        editorHint.textContent = t(
          'ob.held.saveHint',
          null,
          'Saving briefly interrupts active MeshHarbor connections across this device to apply the new ceiling.',
        );
        editorWrap.appendChild(editorHint);
        const selection = featurePicker(editorWrap, grant.features || {});

        const saveBtn = document.createElement('button');
        saveBtn.type = 'button';
        saveBtn.className = 'primary sm';
        saveBtn.textContent = grant.revocation_pending
          ? t('ob.held.saveRetry', null, 'Save / retry confirmed cleanup')
          : t('ob.held.saveFeatures', null, 'Save features and restart connections');
        saveBtn.disabled = !grant.invite_id;

        const editorActions = document.createElement('div');
        editorActions.className = 'actions';
        editorActions.appendChild(saveBtn);
        editorWrap.appendChild(editorActions);

        const actions = document.createElement('div');
        actions.className = 'actions inv-held-actions';

        const editToggle = document.createElement('button');
        editToggle.type = 'button';
        editToggle.className = 'sm';
        editToggle.textContent = editorWrap.hidden
          ? t('ob.held.editBtn', null, 'Edit permissions')
          : t('ob.held.hideEditBtn', null, 'Hide permissions');
        editToggle.addEventListener('click', () => {
          editorWrap.hidden = !editorWrap.hidden;
          editToggle.textContent = editorWrap.hidden
            ? t('ob.held.editBtn', null, 'Edit permissions')
            : t('ob.held.hideEditBtn', null, 'Hide permissions');
        });

        const leave = document.createElement('button');
        leave.type = 'button';
        leave.className = 'danger sm';
        leave.textContent = t('ob.held.leave', null, 'Leave invitation');

        // Inline two-step leave confirmation box (prevents accidental 1-click revoke).
        const confirmBox = document.createElement('div');
        confirmBox.className = 'banner banner-warn inv-leave-confirm';
        confirmBox.hidden = !(pendingLeaveHighlight && pendingLeaveHighlight === grant.invite_id);
        const confirmText = document.createElement('p');
        confirmText.className = 'small';
        confirmText.style.margin = '0 0 8px';
        confirmText.textContent =
          held.grants.length === 1 && !held.own_account
            ? t(
                'ob.held.leaveConfirmLast',
                { who },
                'Leave "' + who + '"? This is this device\'s only invitation, so it will disconnect and sign out of temporary access.',
              )
            : t(
                'ob.held.leaveConfirmOne',
                { who },
                'Leave "' + who + '"? They will immediately lose access to this device.',
              );
        const confirmRow = document.createElement('div');
        confirmRow.className = 'actions';
        confirmRow.style.marginTop = '0';
        const confirmYes = document.createElement('button');
        confirmYes.type = 'button';
        confirmYes.className = 'danger sm';
        confirmYes.textContent = t('ob.held.leaveConfirmBtn', null, 'Confirm leave');
        const confirmCancel = document.createElement('button');
        confirmCancel.type = 'button';
        confirmCancel.className = 'sm';
        confirmCancel.textContent = t('common.cancel', null, 'Cancel');
        confirmRow.append(confirmYes, confirmCancel);
        confirmBox.append(confirmText, confirmRow);

        const result = document.createElement('p');
        result.className = 'small inv-held-result';

        saveBtn.addEventListener('click', async () => {
          saveBtn.disabled = true;
          leave.disabled = true;
          result.textContent = t(
            'ob.held.saving',
            null,
            'Saving permissions and confirming cleanup…',
          );
          try {
            const msg = await invoke('cmd_invite_features', {
              inviteId: grant.invite_id,
              features: selection(),
              expectedRevision: grant.features_revision || 0,
            });
            result.textContent = msg || t('ob.held.savedOk', null, 'Permissions updated.');
            await refreshInvitations();
          } catch (e) {
            result.textContent = t('ob.held.notCompleted', { err: e }, 'Not fully completed: ' + e);
          } finally {
            saveBtn.disabled = !grant.invite_id;
            leave.disabled = false;
          }
        });

        leave.addEventListener('click', () => {
          confirmBox.hidden = false;
        });
        confirmCancel.addEventListener('click', () => {
          confirmBox.hidden = true;
          pendingLeaveHighlight = null;
        });
        confirmYes.addEventListener('click', async () => {
          saveBtn.disabled = true;
          leave.disabled = true;
          confirmYes.disabled = true;
          confirmCancel.disabled = true;
          result.textContent = t('ob.held.leaving', null, 'Leaving invitation…');
          try {
            await invoke('cmd_leave', { inviteId: grant.invite_id || null });
            pendingLeaveHighlight = null;
            await refreshStatus();
            if (window.MeshHarbor.refreshDeviceView) void window.MeshHarbor.refreshDeviceView();
            await refreshInvitations();
          } catch (e) {
            result.textContent = t('ob.held.leaveFailed', { err: e }, 'Could not leave invitation: ' + e);
            saveBtn.disabled = !grant.invite_id;
            leave.disabled = false;
            confirmYes.disabled = false;
            confirmCancel.disabled = false;
          }
        });

        actions.append(editToggle, leave);
        card.append(actions, confirmBox, editorWrap, result);
        target.appendChild(card);
      }
      if (pendingLeaveHighlight) {
        const el = target.querySelector
          ? target.querySelector('[data-invite-id="' + pendingLeaveHighlight + '"]')
          : null;
        if (el && typeof el.scrollIntoView === 'function') {
          el.scrollIntoView({ behavior: 'smooth', block: 'center' });
        }
      }
    } catch (e) {
      if (seq !== invitesSeq) return;
      target.replaceChildren();
      const errEl = document.createElement('p');
      errEl.className = 'error small';
      errEl.textContent = t('ob.held.readFailed', { err: e }, 'Could not read invitations: ' + e);
      target.appendChild(errEl);
    }
  }

  /**
   * Real staged connection verifier after `cmd_join`:
   *   1. Redeemed & saved locally
   *   2. Background service started (with 1-click install/start recovery if failed)
   *   3. Connected to control server
   *   4. Private network (Overlay) ready
   */
  function startJoinProgressTracker(outcome, previewInfo) {
    stopProgressPoll();
    const gen = ++progressPollGen;
    const box = $('join-progress');
    if (!box) return;
    box.hidden = false;

    const targetAid = outcome.joined_agent_id || null;
    const targetServer =
      previewInfo && previewInfo.server ? String(previewInfo.server).replace(/\/+$/, '') : '';
    const who =
      (outcome.inviter && outcome.org ? outcome.inviter + ' (' + outcome.org + ')' : '') ||
      outcome.inviter ||
      outcome.org ||
      (previewInfo && previewInfo.from) ||
      t('ob.held.fallbackTitle', null, 'Invitation');
    const untilMs = outcome.access_until_ms || (previewInfo && previewInfo.access_until_ms) || 0;
    const untilStr = untilMs ? new Date(untilMs).toLocaleString() : '';

    let serviceStarted = outcome.service_started !== false;
    let serviceError = outcome.service_error || '';
    const startedAt = Date.now();
    const TIMEOUT_MS = 45_000;

    function render(state) {
      box.replaceChildren();
      const head = document.createElement('div');
      head.className = 'card-title-row';
      const title = document.createElement('strong');
      const chip = document.createElement('span');

      if (state.phase === 'ready') {
        title.textContent = t('ob.prog.readyTitle', { who }, 'Ready — ' + who + ' can reach this device');
        chip.className = 'chip chip-ok';
        chip.textContent = t('ob.held.stateOnline', null, 'Online');
      } else if (state.phase === 'service_error') {
        title.textContent = t(
          'ob.prog.serviceErrTitle',
          null,
          'Invitation saved, but the background service did not start',
        );
        chip.className = 'chip chip-err';
        chip.textContent = t('ob.prog.actionNeeded', null, 'Action needed');
      } else if (state.phase === 'timeout') {
        title.textContent = t(
          'ob.prog.timeoutTitle',
          null,
          'Invitation saved — still connecting in the background',
        );
        chip.className = 'chip chip-warn';
        chip.textContent = t('ob.held.stateConnecting', null, 'Connecting…');
      } else {
        title.textContent = t('ob.prog.connectingTitle', { who }, 'Connecting to ' + who + '…');
        chip.className = 'chip chip-warn';
        chip.textContent = t('ob.held.stateConnecting', null, 'Connecting…');
      }
      head.append(title, chip);
      box.appendChild(head);

      const list = document.createElement('ol');
      list.className = 'inv-steps';
      const steps = [
        { label: t('ob.prog.stepSaved', null, 'Invite code redeemed and saved'), status: 'ok' },
        {
          label: t('ob.prog.stepService', null, 'Background service running'),
          status: state.serviceOk ? 'ok' : state.phase === 'service_error' ? 'err' : 'active',
        },
        {
          label: t('ob.prog.stepServer', null, 'Connected to control server'),
          status: state.serverOk ? 'ok' : state.serviceOk ? 'active' : 'pending',
        },
        {
          label: t('ob.prog.stepOverlay', null, 'Private network ready'),
          status: state.overlayOk ? 'ok' : state.serverOk ? 'active' : 'pending',
        },
      ];
      for (const s of steps) {
        const li = document.createElement('li');
        li.className = 'inv-step inv-step-' + s.status;
        const icon = s.status === 'ok' ? '✓' : s.status === 'err' ? '✕' : s.status === 'active' ? '…' : '○';
        li.textContent = icon + ' ' + s.label;
        list.appendChild(li);
      }
      box.appendChild(list);

      if (untilStr && state.phase === 'ready') {
        const sub = document.createElement('p');
        sub.className = 'muted small';
        sub.style.margin = '6px 0';
        sub.textContent = t('ob.prog.readySub', { until: untilStr }, 'Access stays active until ' + untilStr + '.');
        box.appendChild(sub);
      }

      if (state.phase === 'service_error' && serviceError) {
        const errP = document.createElement('p');
        errP.className = 'error small';
        errP.style.whiteSpace = 'pre-wrap';
        errP.textContent = serviceError;
        box.appendChild(errP);

        const note = document.createElement('p');
        note.className = 'muted small';
        note.textContent = t(
          'ob.prog.savedNoNewCode',
          null,
          'Your invitation is already saved — you do NOT need a new invite code. Start the service below to bring this device online.',
        );
        box.appendChild(note);
      }

      if (state.phase === 'timeout') {
        const note = document.createElement('p');
        note.className = 'muted small';
        note.textContent = t(
          'ob.prog.timeoutNote',
          null,
          'The background service is running, but connection has not finished yet. Check your internet/proxy or open the service logs.',
        );
        box.appendChild(note);
      }

      const actions = document.createElement('div');
      actions.className = 'actions';
      if (state.phase === 'service_error') {
        const fixBtn = document.createElement('button');
        fixBtn.type = 'button';
        fixBtn.className = 'primary';
        fixBtn.textContent = t('ob.prog.fixServiceBtn', null, 'Install & start service');
        fixBtn.addEventListener('click', async () => {
          const clickGen = progressPollGen;
          fixBtn.disabled = true;
          fixBtn.textContent = t('ob.prog.startingService', null, 'Starting service…');
          try {
            await invoke('cmd_service_start');
            if (
              clickGen !== progressPollGen ||
              box.hidden ||
              (document.body && typeof document.body.contains === 'function' && !document.body.contains(box))
            ) {
              return;
            }
            startJoinProgressTracker(
              { ...outcome, service_started: true, service_error: null },
              previewInfo,
            );
          } catch (e) {
            if (
              clickGen !== progressPollGen ||
              box.hidden ||
              (document.body && typeof document.body.contains === 'function' && !document.body.contains(box))
            ) {
              return;
            }
            serviceError = String(e);
            render({ phase: 'service_error', serviceOk: false, serverOk: false, overlayOk: false });
          }
        });
        actions.appendChild(fixBtn);
      } else if (state.phase === 'timeout') {
        const retryBtn = document.createElement('button');
        retryBtn.type = 'button';
        retryBtn.className = 'primary';
        retryBtn.textContent = t('ob.prog.recheckBtn', null, 'Check again');
        retryBtn.addEventListener('click', () => {
          startJoinProgressTracker({ ...outcome, service_started: true, service_error: null }, previewInfo);
        });
        const logsBtn = document.createElement('button');
        logsBtn.type = 'button';
        logsBtn.textContent = t('st.files.openLogs', null, 'Open logs folder');
        logsBtn.addEventListener('click', () => void invoke('cmd_open_log_dir'));
        actions.append(retryBtn, logsBtn);
      } else if (state.phase === 'ready') {
        const doneBtn = document.createElement('button');
        doneBtn.type = 'button';
        doneBtn.className = 'primary';
        doneBtn.textContent = t('ob.form.gotoOverview', null, 'Go to Overview');
        doneBtn.addEventListener('click', () => navigate('overview'));
        actions.appendChild(doneBtn);
      }
      if (actions.children.length) box.appendChild(actions);
    }

    async function pollOnce() {
      if (gen !== progressPollGen) return;
      if (!serviceStarted) {
        render({ phase: 'service_error', serviceOk: false, serverOk: false, overlayOk: false });
        return;
      }
      let dv = null;
      try {
        dv = await invoke('cmd_device_view');
      } catch (_) {}
      if (gen !== progressPollGen) return;
      const serviceOk = Boolean(dv && dv.available);
      const st = serviceOk ? (dv.status || {}) : null;
      const orgs = (st && Array.isArray(st.orgs)) ? st.orgs : [];
      const matchingTempOrg = orgs.find((o) => {
        if (!o || !o.temporary) return false;
        if (targetAid) {
          return Boolean(o.agent_id && o.agent_id === targetAid);
        }
        if (targetServer && o.server_url) {
          return String(o.server_url).replace(/\/+$/, '') === targetServer;
        }
        return true;
      });
      const isPrimaryTarget = Boolean(
        st &&
          ((targetAid && st.node_id === targetAid) ||
            (!targetAid && !matchingTempOrg && orgs.some((o) => o && o.primary && o.temporary))),
      );
      const serverOk = isPrimaryTarget
        ? Boolean(st && st.connected)
        : Boolean(matchingTempOrg && matchingTempOrg.connected);
      const overlayOk = isPrimaryTarget
        ? Boolean(serverOk && st && st.overlay_ip)
        : Boolean(serverOk && matchingTempOrg && matchingTempOrg.overlay_ip);

      if (serviceOk && serverOk && overlayOk) {
        stopProgressPoll();
        render({ phase: 'ready', serviceOk: true, serverOk: true, overlayOk: true });
        void refreshStatus();
        if (window.MeshHarbor.refreshDeviceView) void window.MeshHarbor.refreshDeviceView();
        void refreshInvitations();
        return;
      }
      if (Date.now() - startedAt >= TIMEOUT_MS) {
        stopProgressPoll();
        render({
          phase: serviceOk ? 'timeout' : 'service_error',
          serviceOk,
          serverOk,
          overlayOk,
        });
        return;
      }
      render({ phase: 'connecting', serviceOk, serverOk, overlayOk });
      if (gen === progressPollGen) {
        progressPollTimer = setTimeout(() => void pollOnce(), 1000);
      }
    }

    void pollOnce();
  }

  async function prefillDeviceName() {
    try {
      const name = await invoke('cmd_default_device_name');
      const el = $('device-name');
      if (el && !el.value) el.value = name;
      const joinName = $('join-device-name');
      if (joinName && !joinName.value) joinName.value = name;
    } catch (e) {
      console.warn('default device name lookup failed', e);
    }
  }

  function resultSlot() {
    const el = $('enroll-result');
    el.hidden = false;
    el.replaceChildren();
    return el;
  }

  function showError(text) {
    const el = resultSlot();
    el.className = 'banner banner-error';
    el.textContent = text;
  }

  function showEnrolled(status) {
    const el = resultSlot();
    el.className = 'banner banner-ok';

    const box = document.createElement('div');
    const head = document.createElement('strong');
    head.textContent = t('ob.form.enrolledHead', null, 'Enrolled.');
    box.appendChild(head);

    const detail = document.createElement('p');
    detail.className = 'muted small';
    detail.style.margin = '4px 0 8px';
    const agentId = status.agent_id || '?';
    const tenantId = status.tenant_id || '?';
    detail.textContent = t(
      'ob.form.enrolledDetail',
      { agentId, tenantId },
      'device ' + agentId + ' · tenant ' + tenantId,
    );
    box.appendChild(detail);

    const actions = document.createElement('div');
    actions.className = 'actions';
    actions.style.marginTop = '0';

    const install = document.createElement('button');
    install.type = 'button';
    install.className = 'primary';
    install.textContent = t('ob.form.installAutostart', null, 'Install auto-start');
    install.addEventListener('click', async () => {
      install.disabled = true;
      install.textContent = t('ob.form.installing', null, 'Installing…');
      try {
        await invoke('cmd_service_install', { asService: false });
        install.textContent = t('ob.form.autostartInstalled', null, 'Auto-start installed');
      } catch (e) {
        install.textContent = t('ob.form.installFailed', { err: e }, 'Install failed: ' + e);
        install.disabled = false;
      }
    });
    actions.appendChild(install);

    if (window.MeshHarbor.welcomePending) {
      const tour = document.createElement('button');
      tour.type = 'button';
      tour.textContent = t('ob.form.continueTour', null, 'Continue the Welcome tour');
      tour.addEventListener('click', () => navigate('welcome'));
      actions.appendChild(tour);
    }

    const done = document.createElement('button');
    done.type = 'button';
    done.textContent = t('ob.form.gotoOverview', null, 'Go to Overview');
    done.addEventListener('click', () => navigate('overview'));
    actions.appendChild(done);

    box.appendChild(actions);
    el.appendChild(box);
  }

  let enrolledMode = false;

  function showReEnrolled() {
    const el = resultSlot();
    el.className = 'banner banner-ok';
    const head = document.createElement('strong');
    head.textContent = t('ob.form.reenrolledHead', null, 'Re-enrolled — token refreshed.');
    el.appendChild(head);
    const actions = document.createElement('div');
    actions.className = 'actions';
    const done = document.createElement('button');
    done.type = 'button';
    done.textContent = t('ob.form.gotoOverview', null, 'Go to Overview');
    done.addEventListener('click', () => navigate('overview'));
    actions.appendChild(done);
    el.appendChild(actions);
  }

  function applyOnboardingIntent() {
    if (typeof currentQuery !== 'function') return;
    const q = currentQuery();
    const leaveId = q.get('leave');
    const focus = q.get('focus');
    if (leaveId) {
      pendingLeaveHighlight = leaveId;
      void refreshInvitations();
      return;
    }
    if (focus === 'join') {
      const input = $('join-code');
      if (input && typeof input.focus === 'function') input.focus();
      const card = $('join-card');
      if (card && typeof card.scrollIntoView === 'function') {
        card.scrollIntoView({ behavior: 'smooth', block: 'start' });
      }
    } else if (focus === 'held') {
      const card = $('held-card') || $('held-invitations');
      if (card && typeof card.scrollIntoView === 'function') {
        card.scrollIntoView({ behavior: 'smooth', block: 'start' });
      }
    }
  }

  document.addEventListener('DOMContentLoaded', () => {
    void prefillDeviceName();
    void refreshInvitations();
    $('refresh-invitations').addEventListener('click', refreshInvitations);

    function paintEnrollBtn() {
      const btn = $('btn-enroll');
      if (btn && !btn.disabled) {
        btn.textContent = enrolledMode
          ? t('ob.form.reenrollBtn', null, 'Re-enroll this device')
          : t('ob.form.enrollBtn', null, 'Enroll this device');
      }
    }

    on('status', (s) => {
      const personal = !!(
        s && (typeof s.personal_enrolled === 'boolean' ? s.personal_enrolled : s.enrolled)
      );
      enrolledMode = personal;
      const loginCard = $('login-card');
      if (loginCard) loginCard.hidden = personal;
      paintEnrollBtn();
      const note = $('onboard-reenroll-note');
      if (note) note.hidden = !enrolledMode;
      const server = $('server');
      const name = $('device-name');
      if (server) {
        server.disabled = enrolledMode;
        if (enrolledMode && s.server_url) server.value = s.server_url;
      }
      if (name) {
        name.disabled = enrolledMode;
        if (enrolledMode && s.device_name && !name.matches(':focus')) {
          name.value = s.device_name;
        }
      }
      const joinName = $('join-device-name');
      if (joinName && s && s.device_name && !joinName.value) {
        joinName.value = s.device_name;
      }
    });

    on('deviceView', () => {
      // Keep live status pills on held cards fresh without rebuilding open editors.
      const held = $('held-invitations');
      if (!held || !held.children.length) return;
    });

    document.addEventListener('meshharbor:view', (ev) => {
      if (ev.detail === 'onboarding') {
        void refreshInvitations();
        applyOnboardingIntent();
      } else {
        stopProgressPoll();
      }
    });

    // Keep countdowns fresh every 60s when viewing onboarding.
    setInterval(() => {
      if (window.MeshHarbor.currentView && window.MeshHarbor.currentView() === 'onboarding') {
        const held = $('held-invitations');
        const hasOpenEditor = held && held.querySelector && held.querySelector('.inv-editor-drawer:not([hidden])');
        const hasOpenConfirm = held && held.querySelector && held.querySelector('.inv-leave-confirm:not([hidden])');
        if (!hasOpenEditor && !hasOpenConfirm) void refreshInvitations();
      }
    }, 60_000);

    // Device login flow.
    const loginBtn = $('btn-login');
    let loginWaiting = false;
    if (loginBtn) loginBtn.addEventListener('click', async () => {
      if (loginWaiting) {
        loginBtn.disabled = true;
        try { await invoke('cmd_login_cancel'); } catch (_) {}
        return;
      }
      const deviceName = ($('device-name').value || '').trim();
      if (!deviceName) {
        showError(t('ob.login.fillDeviceName', null, 'Fill in the device name first.'));
        return;
      }
      const box = $('login-pending');
      loginBtn.disabled = true;
      loginBtn.textContent = t('ob.login.starting', null, 'Starting…');
      try {
        const started = await invoke('cmd_login_start', { server: '', deviceName });
        box.hidden = false;
        box.className = 'banner';
        box.replaceChildren();
        const p1 = document.createElement('p');
        p1.textContent = started.opened
          ? t('ob.login.opened', null, 'Approve this device in the browser window that just opened.')
          : t('ob.login.openLink', null, 'Open this link and approve the device:');
        box.appendChild(p1);
        const link = document.createElement('code');
        link.textContent = started.url;
        link.style.wordBreak = 'break-all';
        box.appendChild(link);
        const p2 = document.createElement('p');
        p2.textContent = t(
          'ob.login.showCode',
          { code: started.user_code },
          'The page must show the code ' + started.user_code + '. Waiting for approval…',
        );
        box.appendChild(p2);
        loginWaiting = true;
        loginBtn.disabled = false;
        loginBtn.textContent = t('ob.login.cancel', null, 'Cancel sign-in');
        const s = await invoke('cmd_login_wait', { deviceName });
        box.hidden = true;
        showEnrolled(s);
        void refreshStatus();
        if (window.MeshHarbor.refreshDeviceView) void window.MeshHarbor.refreshDeviceView();
        void refreshInvitations();
      } catch (e) {
        box.hidden = true;
        if (!String(e).includes('sign-in cancelled')) {
          showError(t('ob.login.failed', { err: e }, 'Sign-in failed: ' + e));
        }
      } finally {
        loginWaiting = false;
        loginBtn.disabled = false;
        loginBtn.textContent = t('ob.login.btn', null, 'Sign in…');
      }
    });

    // Invitations: smart format/paste, inline feedback, rich preview, real progress.
    const joinInput = $('join-code');
    const joinBtn = $('btn-join');

    if (joinInput) {
      joinInput.addEventListener('input', () => {
        const formatted = formatTypedCode(joinInput.value);
        if (formatted !== joinInput.value) joinInput.value = formatted;
        showJoinFeedback('', '');
      });
      joinInput.addEventListener('keydown', (ev) => {
        if (ev.key === 'Enter' && joinBtn && !joinBtn.disabled) {
          ev.preventDefault();
          joinBtn.click();
        }
      });
    }

    if (joinBtn) joinBtn.addEventListener('click', async () => {
      const raw = (joinInput && joinInput.value) || '';
      const parsed = extractInviteCode(raw);
      if (parsed.ambiguous) {
        showJoinFeedback(
          'warn',
          t('ob.join.ambiguousCode', null, 'Multiple 8-digit numbers were found — paste only the invite code (like 1234-5678).'),
        );
        return;
      }
      if (!parsed.code) {
        showJoinFeedback(
          'error',
          t('ob.join.badCode', null, 'An invite code is 8 digits, like 1234-5678.'),
        );
        return;
      }
      const code = parsed.code;
      if (joinInput) joinInput.value = code;
      showJoinFeedback('', '');
      stopProgressPoll();
      const prog = $('join-progress');
      if (prog) prog.hidden = true;

      const joinNameEl = $('join-device-name');
      const fallbackNameEl = $('device-name');
      const deviceName = (
        (joinNameEl && joinNameEl.value) ||
        (fallbackNameEl && fallbackNameEl.value) ||
        ''
      ).trim();

      const box = $('join-pending');
      joinBtn.disabled = true;
      joinBtn.textContent = t('ob.join.checking', null, 'Checking…');
      let p;
      try {
        p = await invoke('cmd_join_preview', { code });
        if (!p.features_supported) {
          throw new Error(
            t('ob.join.unsupportedServer', null, 'Update the server first: it cannot enforce selected invitation features.'),
          );
        }
      } catch (e) {
        showJoinFeedback('error', t('ob.join.checkFailed', { err: e }, 'Could not check the code: ' + e));
        joinBtn.disabled = false;
        joinBtn.textContent = t('ob.join.checkBtn', null, 'Review invitation');
        return;
      }

      box.replaceChildren();
      const header = document.createElement('div');
      header.className = 'card-title-row';
      const h4 = document.createElement('strong');
      h4.textContent = t('ob.join.previewTitle', null, 'Confirm temporary invitation');
      header.appendChild(h4);
      if (p.gpu_server) {
        const gpuChip = document.createElement('span');
        gpuChip.className = 'chip chip-ok';
        gpuChip.textContent = t('ob.join.gpuBadge', null, 'GPU Server');
        header.appendChild(gpuChip);
      }
      box.appendChild(header);

      const kv = document.createElement('dl');
      kv.className = 'kv inv-preview-kv';
      const addKv = (k, v, mono) => {
        const dt = document.createElement('dt');
        dt.textContent = k;
        const dd = document.createElement('dd');
        if (mono) dd.className = 'mono';
        dd.textContent = v;
        kv.append(dt, dd);
      };
      addKv(t('ob.join.kvInviter', null, 'Invited by'), p.inviter || p.from || '—', false);
      if (p.org) addKv(t('ob.join.kvOrg', null, 'Organization'), p.org, false);
      if (p.server) addKv(t('ob.join.kvServer', null, 'Server'), p.server, true);
      const until = new Date(p.access_until_ms).toLocaleString();
      const left = fmtRemaining(p.access_until_ms);
      addKv(
        t('ob.join.kvUntil', null, 'Valid for'),
        t('ob.held.untilMeta', { left, when: until }, left + ' left · until ' + until),
        false,
      );
      if (p.allow_role_count > 0) {
        addKv(
          t('ob.join.kvRoles', null, 'Access scope'),
          t(
            'ob.join.rolesNote',
            { n: p.allow_role_count },
            'Inviter + members in ' + p.allow_role_count + ' organization role(s)',
          ),
          false,
        );
      }
      box.appendChild(kv);

      const how = document.createElement('p');
      how.className = 'muted small';
      how.textContent = p.allow_role_count > 0
        ? t(
            'ob.join.previewHintRoles',
            { n: p.allow_role_count },
            'Only the inviter and the selected organization roles can reach this device. This device cannot initiate connections to theirs, and you can change permissions or leave at any time.',
          )
        : t(
            'ob.join.previewHint',
            null,
            'Only the inviter can reach this device. It cannot initiate connections to theirs, and you can change permissions or leave at any time.',
          );
      box.appendChild(how);

      const selection = featurePicker(box, null);

      const row = document.createElement('div');
      row.className = 'actions';
      const accept = document.createElement('button');
      accept.type = 'button';
      accept.className = 'primary';
      accept.textContent = t('ob.join.accept', null, 'Accept & connect');
      const cancel = document.createElement('button');
      cancel.type = 'button';
      cancel.textContent = t('common.cancel', null, 'Cancel');
      row.append(accept, cancel);
      box.appendChild(row);
      box.hidden = false;

      const reset = () => {
        box.hidden = true;
        joinBtn.disabled = false;
        joinBtn.textContent = t('ob.join.checkBtn', null, 'Review invitation');
      };
      cancel.addEventListener('click', reset);
      accept.addEventListener('click', async () => {
        accept.disabled = true;
        cancel.disabled = true;
        accept.textContent = t('ob.join.joining', null, 'Joining…');
        try {
          const res = await invoke('cmd_join', {
            code,
            deviceName,
            features: selection(),
            server: p.server || null,
          });
          reset();
          if (joinInput) joinInput.value = '';
          if (!window.MeshHarbor.currentView || window.MeshHarbor.currentView() === 'onboarding') {
            startJoinProgressTracker(res || {}, p);
          }
          void refreshStatus();
          if (window.MeshHarbor.refreshDeviceView) void window.MeshHarbor.refreshDeviceView();
          void refreshInvitations();
        } catch (e) {
          reset();
          showJoinFeedback('error', t('ob.join.failed', { err: e }, 'Could not join: ' + e));
        }
      });
    });

    $('enroll-form').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const token = $('token').value.trim();
      const btn = $('btn-enroll');

      if (enrolledMode) {
        if (!token) {
          showError(t('ob.form.pasteToken', null, 'Paste a fresh enrollment token.'));
          return;
        }
        btn.disabled = true;
        btn.textContent = t('ob.form.reenrolling', null, 'Re-enrolling…');
        try {
          await invoke('cmd_re_enroll', { token });
          $('token').value = '';
          showReEnrolled();
          void refreshStatus();
        } catch (e) {
          showError(t('ob.form.reenrollFailed', { err: e }, 'Re-enrollment failed: ' + e));
        } finally {
          btn.disabled = false;
          paintEnrollBtn();
        }
        return;
      }

      const server = $('server').value.trim();
      const deviceName = $('device-name').value.trim();
      if (!server || !deviceName || !token) {
        showError(t('ob.form.fillAll', null, 'Fill all three fields.'));
        return;
      }
      btn.disabled = true;
      btn.textContent = t('ob.form.enrolling', null, 'Enrolling…');
      try {
        const s = await invoke('cmd_enroll', { server, token, deviceName });
        $('token').value = '';
        showEnrolled(s);
        void refreshStatus();
        if (window.MeshHarbor.refreshDeviceView) void window.MeshHarbor.refreshDeviceView();
        void refreshInvitations();
      } catch (e) {
        showError(t('ob.form.enrollFailed', { err: e }, 'Enrollment failed: ' + e));
      } finally {
        btn.disabled = false;
        paintEnrollBtn();
      }
    });

    document.addEventListener('meshharbor:lang', () => {
      paintEnrollBtn();
      if (loginBtn && !loginBtn.disabled) {
        loginBtn.textContent = loginWaiting
          ? t('ob.login.cancel', null, 'Cancel sign-in')
          : t('ob.login.btn', null, 'Sign in…');
      }
      if (joinBtn && !joinBtn.disabled) {
        joinBtn.textContent = t('ob.join.checkBtn', null, 'Review invitation');
      }
      void refreshInvitations();
    });

    // Expose pure helpers for headless regression tests.
    window.MeshHarbor._inviteHelpers = { extractInviteCode, formatTypedCode };
  });
})();
