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
 *
 * All dynamic content is built with createElement/textContent (never innerHTML).
 */
(function () {
  'use strict';
  const {
    $,
    invoke,
    on,
    get,
    appMode,
    isPersonalSignedIn,
    navigate,
    currentView,
    currentQuery,
    refreshStatus,
    formatGuiError,
    getDefaultServerUrl,
  } = window.MeshHarbor;
  const t = (key, params, fallback) =>
    window.MeshHarborI18n ? window.MeshHarborI18n.t(key, params) : fallback;

  function epochNow() {
    return typeof get === 'function' ? (get('authEpoch') || 0) : 0;
  }

  function formatErr(e, op) {
    if (typeof formatGuiError === 'function') return formatGuiError(e, op || 'onboarding');
    return String(e && e.message ? e.message : e);
  }

  function fmtLocaleDateTime(epochMs) {
    if (!epochMs) return '';
    if (window.MeshHarbor && typeof window.MeshHarbor.fmtLocaleDateTime === 'function') {
      return window.MeshHarbor.fmtLocaleDateTime(epochMs);
    }
    const locale =
      window.MeshHarborI18n && window.MeshHarborI18n.getLang() === 'zh-CN' ? 'zh-CN' : 'en-US';
    try {
      return new Date(epochMs).toLocaleString(locale);
    } catch (_) {
      return new Date(epochMs).toLocaleString();
    }
  }

  function scrollBehavior() {
    try {
      return window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches
        ? 'auto'
        : 'smooth';
    } catch (_) {
      return 'smooth';
    }
  }

  function shouldRefreshInvitationsNow() {
    const view = typeof currentView === 'function' ? currentView() : 'onboarding';
    if (view === 'onboarding') return true;
    const mode = typeof appMode === 'function' ? appMode() : null;
    if (mode === 'guest' || mode === 'signedIn') return true;
    const auth = get ? get('auth') : null;
    if (!mode && auth && (auth.phase === 'invitedOnly' || auth.phase === 'enrolled' || auth.has_invitations)) {
      return true;
    }
    return false;
  }

  function isPersonalNow(s) {
    if (typeof appMode === 'function' && s === undefined) {
      return appMode() === 'signedIn';
    }
    if (typeof isPersonalSignedIn === 'function') return Boolean(isPersonalSignedIn(s));
    const st = s !== undefined ? s : (get ? get('status') : null);
    return !!(st && (typeof st.personal_enrolled === 'boolean' ? st.personal_enrolled : st.enrolled));
  }

  function normalizeOpId(raw) {
    if (typeof raw === 'number') {
      return Number.isSafeInteger(raw) && raw > 0 ? raw : null;
    }
    if (typeof raw === 'string') {
      const trimmed = raw.trim();
      if (/^[1-9]\d*$/.test(trimmed)) {
        const parsed = Number(trimmed);
        return Number.isSafeInteger(parsed) && parsed > 0 ? parsed : null;
      }
    }
    return null;
  }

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
      fallbackTitle: 'Network',
      items: [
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
        row.className = 'inv-feat-row vpn-switch-label vpn-switch-compact';
        const input = document.createElement('input');
        input.type = 'checkbox';
        input.className = 'vpn-switch-input';
        // Default for new invite: Remote support (view+control+clipboard+files)
        // when `initial === null` — or exact booleans when editing existing grant.
        input.checked =
          initial === null
            ? ['desktop_view', 'desktop_control', 'clipboard', 'files'].includes(item.name)
            : initial[item.name] === true;
        inputs[item.name] = input;
        const track = document.createElement('span');
        track.className = 'vpn-switch-track';
        const txt = document.createElement('span');
        txt.textContent = t(item.labelKey, null, item.fallback);
        row.append(input, track, txt);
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
      'SSH and commands may run with system privileges; Network access can reach system ports. Local OFF switches, admin policies and OS permissions still apply. You can narrow or leave at any time.',
    );
    wrap.appendChild(warning);
    parent.appendChild(wrap);

    return () =>
      ALL_FEATURES.filter((name) => inputs[name] && inputs[name].checked).join(',') || 'none';
  }

  function isElevationCancelledError(err) {
    const msg = String(err || '').toLowerCase();
    if (!msg) return false;
    return (
      /administrator\s+(?:approval|authentication|elevation)[^.\n]*(?:cancel+ed|denied|declined)/.test(msg) ||
      /\buac\b[^.\n]*(?:cancel+ed|denied|declined)/.test(msg) ||
      /\buser\s+cancel+ed\b/.test(msg) ||
      /\belevation\b[^.\n]*(?:cancel+ed|denied|declined)/.test(msg)
    );
  }

  let invitesSeq = 0;
  let invitesInFlight = 0;
  let pendingLeaveHighlight = null;
  let progressPollTimer = null;
  let progressPollGen = 0;
  let lastGoodHeld = null;
  let heldBadgeRefs = [];
  let heldResultRefs = [];
  let heldCardResults = new Map();
  let cleanupPendingInvites = new Map();
  let heldReloadPendingState = null;
  let heldReloadPendingRef = null;
  let preserveReloadNoticeAcrossReset = false;
  let joinFeedbackState = null;
  let heldWarnState = null;
  let enrollResultState = null;
  let lastJoinProgressRepaint = null;
  let localLoginApproval = null;
  let localSwitchApproval = null;
  let loginWaiting = false;
  let switchWaiting = false;
  let loginOpSeq = 0;
  let activeLoginOpId = null;
  let switchOpSeq = 0;
  let activeSwitchOpId = null;
  let joinOpSeq = 0;
  let targetLoginServer = '';
  let repaintAuthFromIntent = null;

  function stopProgressPoll() {
    progressPollGen += 1;
    if (progressPollTimer) {
      clearTimeout(progressPollTimer);
      progressPollTimer = null;
    }
  }

  function paintJoinFeedback() {
    const el = $('join-feedback');
    if (!el) return;
    if (!joinFeedbackState) {
      el.hidden = true;
      el.textContent = '';
      return;
    }
    el.hidden = false;
    el.className = 'banner' + (joinFeedbackState.tone ? ' banner-' + joinFeedbackState.tone : '');
    el.textContent = joinFeedbackState.key
      ? t(joinFeedbackState.key, joinFeedbackState.params, joinFeedbackState.fallback)
      : joinFeedbackState.text || '';
  }

  function showJoinFeedback(tone, keyOrText, params, fallback) {
    const el = $('join-feedback');
    if (!el) {
      if (fallback !== undefined || params !== undefined) {
        showErrorKey(keyOrText, params, fallback);
      } else {
        showError(keyOrText);
      }
      return;
    }
    if (!keyOrText) {
      joinFeedbackState = null;
    } else if (fallback !== undefined || params !== undefined) {
      joinFeedbackState = {
        tone,
        key: keyOrText,
        params: params || null,
        fallback: fallback || keyOrText,
      };
    } else {
      joinFeedbackState = { tone, key: null, text: String(keyOrText) };
    }
    paintJoinFeedback();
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

  function isGrantOrgConnected(grantAgentId, grant, dv) {
    const st = dv && dv.available ? dv.status : null;
    if (!st) return false;
    const orgs = Array.isArray(st.orgs) ? st.orgs : [];
    const aid = (grant && grant.agent_id) || grantAgentId || null;
    if (aid) {
      const exact = orgs.find((o) => o && o.agent_id === aid);
      if (exact) return Boolean(exact.connected);
      if (st.node_id && st.node_id === aid && st.personal_enrolled === false) {
        return Boolean(st.connected);
      }
    }
    const tempOrgs = orgs.filter((o) => o && o.temporary);
    if (tempOrgs.length === 1 && (!aid || !tempOrgs[0].agent_id)) {
      return Boolean(tempOrgs[0].connected);
    }
    return false;
  }

  function isCleanupPending(grant) {
    if (!grant) return false;
    if (grant.cleanup_pending === true) return true;
    return Boolean(grant.invite_id && cleanupPendingInvites.has(grant.invite_id));
  }

  function hasPendingHeldState() {
    if (heldReloadPendingState || cleanupPendingInvites.size > 0) return true;
    const grants = lastGoodHeld && Array.isArray(lastGoodHeld.grants) ? lastGoodHeld.grants : [];
    return grants.some(([, g]) => Boolean(g && (g.revocation_pending || isCleanupPending(g))));
  }

  function hasUserOpenEditorOrConfirm() {
    const held = $('held-invitations');
    if (!held) return false;
    if (typeof held.querySelectorAll === 'function') {
      const openEditors = held.querySelectorAll('.inv-editor-drawer:not([hidden])');
      for (const el of openEditors) {
        if (!el.dataset || !el.dataset.autoOpened) return true;
      }
      return Boolean(
        typeof held.querySelector === 'function' &&
          held.querySelector('.inv-leave-confirm:not([hidden])'),
      );
    }
    if (typeof held.querySelector === 'function') {
      const openEditor = held.querySelector('.inv-editor-drawer:not([hidden])');
      const openConfirm = held.querySelector('.inv-leave-confirm:not([hidden])');
      return Boolean(
        (openEditor && (!openEditor.dataset || !openEditor.dataset.autoOpened)) || openConfirm,
      );
    }
    return false;
  }

  function grantLiveBadge(grantAgentId, grant) {
    const dv = get ? get('deviceView') : null;
    const connected = isGrantOrgConnected(grantAgentId, grant, dv);
    if (grant.revocation_pending || isCleanupPending(grant)) {
      return { cls: 'chip-warn', text: t('ob.held.stateRevoking', null, 'Cleanup pending') };
    }
    if (!dv || !dv.available) {
      return { cls: 'chip-err', text: t('ob.held.stateServiceOff', null, 'Service offline') };
    }
    const leftMs = grant.access_until_ms - Date.now();
    if (leftMs <= 0) {
      return { cls: 'chip-muted', text: t('ob.time.expired', null, 'Expired') };
    }
    if (!connected) {
      return { cls: 'chip-warn', text: t('ob.held.stateConnecting', null, 'Connecting…') };
    }
    if (leftMs < 3600_000) {
      return { cls: 'chip-warn', text: t('ob.held.stateExpiring', null, 'Expiring soon') };
    }
    return { cls: 'chip-ok', text: t('ob.held.stateOnline', null, 'Online') };
  }

  function refreshHeldLiveBadges() {
    for (const ref of heldBadgeRefs) {
      const info = grantLiveBadge(ref.agentId, ref.grant);
      ref.badge.className = 'chip ' + info.cls;
      ref.badge.textContent = info.text;
    }
  }

  function paintHeldWarn() {
    const warn = $('held-invitations-warn');
    if (!warn) return;
    if (!heldWarnState) {
      warn.textContent = '';
      warn.hidden = true;
      return;
    }
    warn.textContent = heldWarnState.key
      ? t(heldWarnState.key, heldWarnState.params, heldWarnState.fallback)
      : heldWarnState.text || '';
    warn.hidden = !warn.textContent;
  }

  function setHeldWarn(keyOrText, params, fallback, kindOrCleanup) {
    const kind =
      kindOrCleanup === true
        ? 'cleanup'
        : typeof kindOrCleanup === 'string'
          ? kindOrCleanup
          : null;
    if (!keyOrText) {
      heldWarnState = null;
    } else if (fallback !== undefined || params !== undefined) {
      heldWarnState = {
        key: keyOrText,
        params: params || null,
        fallback: fallback || keyOrText,
        kind,
      };
    } else {
      heldWarnState = { key: null, text: String(keyOrText), kind };
    }
    paintHeldWarn();
  }

  function syncHeldWarnBanner() {
    if (cleanupPendingInvites.size > 0) {
      const first = cleanupPendingInvites.values().next().value;
      const detail = first && first.detail ? String(first.detail).trim() : '';
      if (detail) {
        setHeldWarn(
          'ob.held.cleanupPendingWarnDetail',
          { detail },
          'Server access was revoked, but local configuration cleanup failed (' +
            detail +
            '). Retry leaving or removing this invitation to finish cleanup.',
          'cleanup',
        );
      } else {
        setHeldWarn(
          'ob.held.cleanupPendingWarn',
          null,
          'Server access was revoked, but local configuration cleanup failed. Retry leaving or removing this invitation to finish cleanup.',
          'cleanup',
        );
      }
      return;
    }
    if (heldReloadPendingState) {
      setHeldWarn(
        heldReloadPendingState.key,
        heldReloadPendingState.params,
        heldReloadPendingState.fallback,
        'reloadPending',
      );
      return;
    }
    if (heldWarnState && (heldWarnState.kind === 'cleanup' || heldWarnState.kind === 'reloadPending')) {
      setHeldWarn('');
    }
  }

  function paintHeldCardResult(el, entry) {
    if (!el) return;
    if (!entry) {
      el.textContent = '';
      return;
    }
    el.textContent = entry.key
      ? t(entry.key, entry.params, entry.fallback)
      : entry.text || '';
  }

  function refreshHeldCardResults() {
    for (const ref of heldResultRefs) {
      paintHeldCardResult(ref.el, heldCardResults.get(ref.cardKey) || null);
    }
  }

  function renderHeldList(held) {
    const target = $('held-invitations');
    if (!target) return;
    heldBadgeRefs = [];
    heldResultRefs = [];
    target.replaceChildren();
    if (!held || !held.grants.length) {
      const empty = document.createElement('p');
      empty.className = 'muted small';
      empty.textContent = t('ob.held.none', null, 'No invitation is recorded on this device.');
      target.appendChild(empty);
      return;
    }
    for (const [grantAgentId, grant] of held.grants) {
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
      const badgeInfo = grantLiveBadge(grantAgentId, grant);
      const badge = document.createElement('span');
      badge.className = 'chip ' + badgeInfo.cls;
      badge.textContent = badgeInfo.text;
      heldBadgeRefs.push({ agentId: grantAgentId, grant, badge });
      head.append(title, badge);
      card.appendChild(head);

      const meta = document.createElement('p');
      meta.className = 'muted small inv-held-meta';
      const when = fmtLocaleDateTime(grant.access_until_ms);
      const left = fmtRemaining(grant.access_until_ms);
      meta.textContent = t(
        'ob.held.untilMeta',
        { left, when },
        left + ' left · until ' + when,
      );
      card.appendChild(meta);

      renderFeatureChips(card, grant.features);

      const cleanupInfo = grant.invite_id ? cleanupPendingInvites.get(grant.invite_id) : null;
      const cleanupPending = isCleanupPending(grant);
      if (cleanupPending) {
        const detail = (cleanupInfo && cleanupInfo.detail) || grant.cleanup_message || '';
        const cleanupBanner = document.createElement('div');
        cleanupBanner.className = 'banner banner-warn small inv-cleanup-warn';
        cleanupBanner.textContent = detail
          ? t(
              'ob.held.cleanupPendingWarnDetail',
              { detail },
              'Server access was revoked, but local configuration cleanup failed (' +
                detail +
                '). Retry leaving or removing this invitation to finish cleanup.',
            )
          : t(
              'ob.held.cleanupPendingWarn',
              null,
              'Server access was revoked, but local configuration cleanup failed. Retry leaving or removing this invitation to finish cleanup.',
            );
        card.appendChild(cleanupBanner);
      }

      if (grant.revocation_pending) {
        const pending = document.createElement('div');
        pending.className = 'banner banner-warn small';
        pending.textContent = t(
          'ob.held.revocationPending',
          null,
          'Permissions saved; waiting for the background service to finish reloading and confirm session cleanup. This usually clears automatically in a few seconds — click Refresh or Retry if it persists.',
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
      if (grant.revocation_pending && editorWrap.dataset) {
        editorWrap.dataset.autoOpened = 'revocationPending';
      }
      editorWrap.addEventListener('change', () => {
        if (editorWrap.dataset) delete editorWrap.dataset.autoOpened;
      });
      editorWrap.addEventListener('click', (ev) => {
        const tEl = ev && ev.target;
        if (tEl && tEl.classList && tEl.classList.contains('inv-preset-btn')) {
          if (editorWrap.dataset) delete editorWrap.dataset.autoOpened;
        }
      });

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
        if (!editorWrap.hidden && editorWrap.dataset) {
          delete editorWrap.dataset.autoOpened;
        }
        editToggle.textContent = editorWrap.hidden
          ? t('ob.held.editBtn', null, 'Edit permissions')
          : t('ob.held.hideEditBtn', null, 'Hide permissions');
      });

      const leave = document.createElement('button');
      leave.type = 'button';
      leave.className = 'danger sm';
      leave.textContent = cleanupPending
        ? t('ob.held.retryLeave', null, 'Retry leave / remove')
        : t('ob.held.leave', null, 'Leave invitation');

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

      const cardKey = grant.invite_id || grantAgentId || '';
      const result = document.createElement('p');
      result.className = 'small inv-held-result';
      heldResultRefs.push({ cardKey, el: result });
      paintHeldCardResult(result, heldCardResults.get(cardKey) || null);

      async function runLeave() {
        const epoch = epochNow();
        saveBtn.disabled = true;
        leave.disabled = true;
        confirmYes.disabled = true;
        confirmCancel.disabled = true;
        heldCardResults.delete(cardKey);
        result.textContent = t('ob.held.leaving', null, 'Leaving invitation…');
        try {
          const leaveRes = await invoke('cmd_leave', { inviteId: grant.invite_id || null });
          if (epoch !== epochNow()) return;
          if (
            leaveRes &&
            typeof leaveRes === 'object' &&
            leaveRes.cleanup_pending === true &&
            !leaveRes.enrollment_removed
          ) {
            if (grant.invite_id) {
              cleanupPendingInvites.set(grant.invite_id, { detail: leaveRes.message || '' });
            }
            syncHeldWarnBanner();
            await refreshInvitations();
            return;
          }
          if (grant.invite_id) cleanupPendingInvites.delete(grant.invite_id);
          const leaveReloadPending = Boolean(
            leaveRes && typeof leaveRes === 'object' && leaveRes.reload_pending === true,
          );
          if (leaveReloadPending) {
            const detail = String(leaveRes.reload_error || '').trim();
            heldReloadPendingState = detail
              ? {
                  key: 'ob.held.leaveReloadPendingDetail',
                  params: { detail },
                  fallback:
                    'Invitation removed locally, but the background service is still finishing reload (' +
                    detail +
                    '). Wait a moment or check Background service in Settings.',
                }
              : {
                  key: 'ob.held.leaveReloadPending',
                  params: null,
                  fallback:
                    'Invitation removed locally, but the background service is still finishing reload. Wait a moment or check Background service in Settings.',
                };
            result.textContent = t(
              heldReloadPendingState.key,
              heldReloadPendingState.params,
              heldReloadPendingState.fallback,
            );
          } else {
            heldReloadPendingState = null;
            heldReloadPendingRef = null;
          }
          syncHeldWarnBanner();
          pendingLeaveHighlight = null;
          preserveReloadNoticeAcrossReset = leaveReloadPending;
          try {
            if (
              leaveRes &&
              typeof leaveRes === 'object' &&
              leaveRes.snapshot &&
              typeof leaveRes.snapshot === 'object' &&
              typeof leaveRes.snapshot.revision === 'number' &&
              window.MeshHarbor.applyAuthSnapshot
            ) {
              window.MeshHarbor.applyAuthSnapshot(leaveRes.snapshot);
            } else if (window.MeshHarbor.refreshAccountState) {
              await window.MeshHarbor.refreshAccountState();
            }
            await refreshStatus();
          } finally {
            preserveReloadNoticeAcrossReset = false;
          }
          if (epoch !== epochNow()) return;
          if (leaveReloadPending) {
            const curAuth = get ? get('auth') : null;
            heldReloadPendingRef = curAuth
              ? { epoch: curAuth.auth_epoch, rev: curAuth.revision }
              : null;
            syncHeldWarnBanner();
          }
          if (window.MeshHarbor.refreshDeviceView) void window.MeshHarbor.refreshDeviceView();
          await refreshInvitations();
        } catch (e) {
          if (epoch !== epochNow()) return;
          const entry = isElevationCancelledError(e)
            ? {
                key: 'ob.invite.elevationCancelled',
                params: null,
                fallback:
                  'Administrator approval was cancelled. Approve the system prompt to grant access on this device.',
              }
            : {
                key: null,
                text: formatErr(e, 'leave_invite'),
              };
          heldCardResults.set(cardKey, entry);
          paintHeldCardResult(result, entry);
          saveBtn.disabled = !grant.invite_id;
          leave.disabled = false;
          confirmYes.disabled = false;
          confirmCancel.disabled = false;
        }
      }

      saveBtn.addEventListener('click', async () => {
        const epoch = epochNow();
        saveBtn.disabled = true;
        leave.disabled = true;
        heldCardResults.delete(cardKey);
        result.textContent = t(
          'ob.held.saving',
          null,
          'Saving permissions and confirming cleanup…',
        );
        try {
          const res = await invoke('cmd_invite_features', {
            inviteId: grant.invite_id,
            features: selection(),
            expectedRevision: grant.features_revision || 0,
          });
          if (epoch !== epochNow()) return;
          if (
            res &&
            typeof res === 'object' &&
            res.cleanup_pending === true &&
            !res.enrollment_removed
          ) {
            if (grant.invite_id) {
              cleanupPendingInvites.set(grant.invite_id, { detail: res.message || '' });
            }
            syncHeldWarnBanner();
            await refreshInvitations();
            return;
          }
          if (grant.invite_id) cleanupPendingInvites.delete(grant.invite_id);
          const featReloadPending = Boolean(
            res && typeof res === 'object' && res.reload_pending === true,
          );
          if (featReloadPending) {
            const detail = String(res.reload_error || '').trim();
            const reloadExpect = {
              inviteId: res.invite_id || grant.invite_id || null,
              minRevision: Number(res.features_revision) || 0,
              expectRemoved: Boolean(res.enrollment_removed),
            };
            heldReloadPendingState = detail
              ? {
                  key: 'ob.invite.reloadPendingDetail',
                  params: { detail },
                  fallback:
                    'Changes were saved, but the background service is still finishing reload (' +
                    detail +
                    '). Wait a moment or check Background service in Settings.',
                  ...reloadExpect,
                }
              : {
                  key: 'ob.invite.reloadPending',
                  params: null,
                  fallback:
                    'Changes were saved, but the background service is still finishing reload. Wait a moment or check Background service in Settings.',
                  ...reloadExpect,
                };
            result.textContent = t(
              heldReloadPendingState.key,
              heldReloadPendingState.params,
              heldReloadPendingState.fallback,
            );
          } else {
            heldReloadPendingState = null;
            heldReloadPendingRef = null;
            const msg =
              res && typeof res === 'object'
                ? res.message || ''
                : typeof res === 'string'
                  ? res
                  : '';
            result.textContent = msg || t('ob.held.savedOk', null, 'Permissions updated.');
          }
          syncHeldWarnBanner();
          if (res && typeof res === 'object' && res.enrollment_removed) {
            preserveReloadNoticeAcrossReset = featReloadPending;
            try {
              if (window.MeshHarbor.refreshAccountState) await window.MeshHarbor.refreshAccountState();
              await refreshStatus();
            } finally {
              preserveReloadNoticeAcrossReset = false;
            }
            if (epoch !== epochNow()) return;
            if (window.MeshHarbor.refreshDeviceView) void window.MeshHarbor.refreshDeviceView();
          }
          if (featReloadPending) {
            const curAuth = get ? get('auth') : null;
            heldReloadPendingRef = curAuth
              ? { epoch: curAuth.auth_epoch, rev: curAuth.revision }
              : null;
            syncHeldWarnBanner();
          }
          await refreshInvitations();
        } catch (e) {
          if (epoch !== epochNow()) return;
          const entry = isElevationCancelledError(e)
            ? {
                key: 'ob.invite.elevationCancelled',
                params: null,
                fallback:
                  'Administrator approval was cancelled. Approve the system prompt to grant access on this device.',
              }
            : {
                key: null,
                text: formatErr(e, 'invite_features'),
              };
          heldCardResults.set(cardKey, entry);
          paintHeldCardResult(result, entry);
        } finally {
          saveBtn.disabled = !grant.invite_id;
          leave.disabled = false;
        }
      });

      leave.addEventListener('click', () => {
        if (cleanupPending) {
          void runLeave();
        } else {
          confirmBox.hidden = false;
        }
      });
      confirmCancel.addEventListener('click', () => {
        confirmBox.hidden = true;
        pendingLeaveHighlight = null;
      });
      confirmYes.addEventListener('click', () => void runLeave());

      actions.append(editToggle, leave);
      card.append(actions, confirmBox, editorWrap, result);
      target.appendChild(card);
    }
    if (pendingLeaveHighlight) {
      const el = target.querySelector
        ? target.querySelector('[data-invite-id="' + pendingLeaveHighlight + '"]')
        : null;
      if (el && typeof el.scrollIntoView === 'function') {
        el.scrollIntoView({ behavior: scrollBehavior(), block: 'center' });
      }
    }
  }

  async function refreshInvitations() {
    const target = $('held-invitations');
    if (!target) return;
    const seq = ++invitesSeq;
    const epoch = epochNow();
    invitesInFlight += 1;
    try {
      const held = await invoke('cmd_invitations');
      if (seq !== invitesSeq || epoch !== epochNow()) return;
      lastGoodHeld = held;
      const grantsList = held && Array.isArray(held.grants) ? held.grants : [];
      const anyRevocationPending = grantsList.some(([, g]) => Boolean(g && g.revocation_pending));
      const anyCleanupPending =
        cleanupPendingInvites.size > 0 ||
        grantsList.some(([, g]) => Boolean(g && isCleanupPending(g)));
      const authNow = get ? get('auth') : null;
      if (
        heldReloadPendingState &&
        !anyRevocationPending &&
        !anyCleanupPending &&
        !(authNow && authNow.reload_pending === true)
      ) {
        let targetSettled = true;
        if (heldReloadPendingState.inviteId) {
          const targetPair = grantsList.find(
            ([, g]) => g && g.invite_id === heldReloadPendingState.inviteId,
          );
          if (heldReloadPendingState.expectRemoved) {
            targetSettled = !targetPair;
          } else {
            const matchedGrant = targetPair ? targetPair[1] : null;
            const minRevision = heldReloadPendingState.minRevision || 0;
            targetSettled = Boolean(
              matchedGrant &&
                (Number(matchedGrant.features_revision) || 0) >= minRevision &&
                !matchedGrant.revocation_pending &&
                !matchedGrant.cleanup_pending &&
                !isCleanupPending(matchedGrant),
            );
          }
        }
        if (targetSettled) {
          heldReloadPendingState = null;
          heldReloadPendingRef = null;
        }
      }
      if (cleanupPendingInvites.size > 0 || heldReloadPendingState) {
        syncHeldWarnBanner();
      } else {
        setHeldWarn('');
      }
      renderHeldList(held);
    } catch (e) {
      if (seq !== invitesSeq || epoch !== epochNow()) return;
      const errMsg = formatErr(e, 'invitations');
      // Preserve last-good invitation cards on transient refresh failure with a
      // non-destructive inline warning instead of wiping active cards.
      if (lastGoodHeld && target.children && target.children.length > 0) {
        setHeldWarn(
          'ob.held.refreshWarn',
          { err: errMsg },
          'Could not refresh invitations right now (' + errMsg + '). Showing the last loaded list.',
          'refresh',
        );
        return;
      }
      setHeldWarn('');
      target.replaceChildren();
      const errEl = document.createElement('p');
      errEl.className = 'error small';
      errEl.textContent = errMsg;
      target.appendChild(errEl);
    } finally {
      invitesInFlight = Math.max(0, invitesInFlight - 1);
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
    const untilStr = untilMs ? fmtLocaleDateTime(untilMs) : '';

    let serviceStarted = outcome.service_started !== false;
    let serviceError = outcome.service_error || '';
    const startedAt = Date.now();
    const TIMEOUT_MS = 45_000;

    let lastRenderedState = null;

    function render(state) {
      lastRenderedState = state;
      lastJoinProgressRepaint = () => {
        if (!box.hidden && lastRenderedState) render(lastRenderedState);
      };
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
          const epoch = epochNow();
          fixBtn.disabled = true;
          fixBtn.textContent = t('ob.prog.startingService', null, 'Starting service…');
          try {
            await invoke('cmd_service_start');
            if (
              clickGen !== progressPollGen ||
              epoch !== epochNow() ||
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
              epoch !== epochNow() ||
              box.hidden ||
              (document.body && typeof document.body.contains === 'function' && !document.body.contains(box))
            ) {
              return;
            }
            serviceError = formatErr(e, 'service_start');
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
      const epoch = epochNow();
      let dv = null;
      try {
        dv = await invoke('cmd_device_view');
      } catch (_) {}
      if (gen !== progressPollGen || epoch !== epochNow()) return;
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
    const epoch = epochNow();
    try {
      const name = await invoke('cmd_default_device_name');
      if (epoch !== epochNow()) return;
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

  function paintEnrollResult() {
    const el = $('enroll-result');
    if (!el) return;
    if (!enrollResultState) {
      el.hidden = true;
      el.replaceChildren();
      return;
    }
    if (enrollResultState.kind === 'error') {
      const slot = resultSlot();
      slot.className = 'banner banner-error';
      slot.textContent = enrollResultState.key
        ? t(enrollResultState.key, enrollResultState.params, enrollResultState.fallback)
        : enrollResultState.text || '';
      return;
    }
    if (enrollResultState.kind === 'enrolled') {
      renderEnrolledBanner(enrollResultState.status);
      return;
    }
    if (enrollResultState.kind === 'reenrolled') {
      renderReEnrolledBanner();
      return;
    }
    if (enrollResultState.kind === 'switched') {
      const slot = resultSlot();
      slot.className = 'banner banner-ok';
      const head = document.createElement('strong');
      head.textContent = t('ob.switch.switchedHead', null, 'Account switched.');
      slot.appendChild(head);
      if (enrollResultState.who) {
        const p = document.createElement('p');
        p.className = 'muted small';
        p.style.margin = '4px 0 0';
        p.textContent = t(
          'ob.switch.switchedDetail',
          { who: enrollResultState.who },
          'Now connected as ' + enrollResultState.who + '.',
        );
        slot.appendChild(p);
      }
    }
  }

  function showError(text) {
    enrollResultState = { kind: 'error', key: null, text: String(text || '') };
    paintEnrollResult();
  }

  function showErrorKey(key, params, fallback) {
    enrollResultState = { kind: 'error', key, params: params || null, fallback: fallback || key };
    paintEnrollResult();
  }

  function showSwitched(who) {
    enrollResultState = { kind: 'switched', who: who || '' };
    paintEnrollResult();
  }

  function renderEnrolledBanner(status) {
    const el = resultSlot();
    el.className = 'banner banner-ok';

    const box = document.createElement('div');
    const head = document.createElement('strong');
    head.textContent = t('ob.form.enrolledHead', null, 'Enrolled.');
    box.appendChild(head);

    const detail = document.createElement('p');
    detail.className = 'muted small';
    detail.style.margin = '4px 0 8px';
    const agentId = (status && status.agent_id) || '?';
    const tenantId = (status && status.tenant_id) || '?';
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
        install.textContent = formatErr(e, 'service_install');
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

  function showEnrolled(status) {
    enrollResultState = { kind: 'enrolled', status: status || {} };
    paintEnrollResult();
  }

  let reauthMode = false;

  function renderReEnrolledBanner() {
    const el = resultSlot();
    el.className = 'banner banner-ok';
    const head = document.createElement('strong');
    head.textContent = t('ob.form.reenrolledHead', null, 'Reconnected — credentials refreshed.');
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

  function showReEnrolled() {
    enrollResultState = { kind: 'reenrolled' };
    paintEnrollResult();
  }

  function renderApprovalBanner(box, approval, onRepaint) {
    if (!box) return;
    if (!approval || (!approval.verificationUrl && !approval.userCode)) {
      box.hidden = true;
      box.replaceChildren();
      return;
    }
    box.hidden = false;
    box.className = approval.browserOpenFailed ? 'banner banner-warn' : 'banner';
    box.replaceChildren();

    const p1 = document.createElement('p');
    p1.textContent = approval.browserOpenFailed
      ? t(
          'ob.login.openFailedManual',
          null,
          'Could not open your browser automatically. Open this link manually to approve this device:',
        )
      : t('ob.login.opened', null, 'Approve this device in the browser window that just opened.');
    box.appendChild(p1);

    if (approval.verificationUrl) {
      const link = document.createElement('code');
      link.textContent = approval.verificationUrl;
      link.style.wordBreak = 'break-all';
      box.appendChild(link);
    }

    if (approval.userCode) {
      const p2 = document.createElement('p');
      p2.textContent = t(
        'ob.login.showCode',
        { code: approval.userCode },
        'The page must show the code ' + approval.userCode + '. Waiting for approval…',
      );
      box.appendChild(p2);
    }

    const isApprovalStillActive = (expectedEpoch, expectedOpId, expectedKind) => {
      if (expectedEpoch !== epochNow()) return false;
      if (expectedKind === 'sign_in') {
        const curOp =
          normalizeOpId(activeLoginOpId) ??
          normalizeOpId(localLoginApproval && localLoginApproval.opId);
        const shared =
          typeof window.MeshHarbor.getPendingApproval === 'function'
            ? window.MeshHarbor.getPendingApproval()
            : null;
        const activeApproval =
          localLoginApproval || (shared && shared.kind === 'sign_in' ? shared : null);
        if (!activeApproval) return false;
        const activeId = normalizeOpId(activeApproval.opId) ?? curOp;
        return expectedOpId === null || activeId === expectedOpId;
      }
      const curOp =
        normalizeOpId(activeSwitchOpId) ??
        normalizeOpId(localSwitchApproval && localSwitchApproval.opId);
      const shared =
        typeof window.MeshHarbor.getPendingApproval === 'function'
          ? window.MeshHarbor.getPendingApproval()
          : null;
      const activeApproval =
        localSwitchApproval || (shared && shared.kind === 'switch' ? shared : null);
      if (!activeApproval) return false;
      const activeId = normalizeOpId(activeApproval.opId) ?? curOp;
      return expectedOpId === null || activeId === expectedOpId;
    };

    const actions = document.createElement('div');
    actions.className = 'actions';
    actions.style.marginTop = '6px';
    if (approval.verificationUrl) {
      const copyUrlBtn = document.createElement('button');
      copyUrlBtn.type = 'button';
      copyUrlBtn.className = 'sm';
      copyUrlBtn.textContent = t('ob.login.copyUrl', null, 'Copy link');
      copyUrlBtn.addEventListener('click', async () => {
        const epochBefore = epochNow();
        const opIdBefore = normalizeOpId(approval.opId);
        const kindBefore = approval.kind;
        const ok = window.MeshHarbor.copyText
          ? await window.MeshHarbor.copyText(approval.verificationUrl)
          : false;
        if (!isApprovalStillActive(epochBefore, opIdBefore, kindBefore)) return;
        approval.copyFeedback = ok
          ? { key: 'ob.login.copiedUrl', fallback: 'Link copied.' }
          : { key: 'ob.login.copyFailed', fallback: 'Could not copy to clipboard.' };
        onRepaint();
      });
      actions.appendChild(copyUrlBtn);
    }
    if (approval.userCode) {
      const copyCodeBtn = document.createElement('button');
      copyCodeBtn.type = 'button';
      copyCodeBtn.className = 'sm';
      copyCodeBtn.textContent = t('ob.login.copyCode', null, 'Copy code');
      copyCodeBtn.addEventListener('click', async () => {
        const epochBefore = epochNow();
        const opIdBefore = normalizeOpId(approval.opId);
        const kindBefore = approval.kind;
        const ok = window.MeshHarbor.copyText
          ? await window.MeshHarbor.copyText(approval.userCode)
          : false;
        if (!isApprovalStillActive(epochBefore, opIdBefore, kindBefore)) return;
        approval.copyFeedback = ok
          ? { key: 'ob.login.copiedCode', fallback: 'Code copied.' }
          : { key: 'ob.login.copyFailed', fallback: 'Could not copy to clipboard.' };
        onRepaint();
      });
      actions.appendChild(copyCodeBtn);
    }
    if (actions.children.length) box.appendChild(actions);

    if (approval.copyFeedback) {
      const fb = document.createElement('p');
      fb.className = 'muted small';
      fb.style.margin = '4px 0 0';
      fb.textContent = t(approval.copyFeedback.key, null, approval.copyFeedback.fallback);
      box.appendChild(fb);
    }
  }

  function syncLoginInteractiveLease() {
    const setLease = window.MeshHarbor && window.MeshHarbor.setLifecycleLease;
    if (typeof setLease !== 'function') return;
    const shared =
      typeof window.MeshHarbor.getPendingApproval === 'function'
        ? window.MeshHarbor.getPendingApproval()
        : null;
    const active = Boolean(
      loginWaiting || switchWaiting || localLoginApproval || localSwitchApproval || shared,
    );
    setLease('login_interactive', active);
  }

  function paintPendingApprovals() {
    syncLoginInteractiveLease();
    const shared =
      typeof window.MeshHarbor.getPendingApproval === 'function'
        ? window.MeshHarbor.getPendingApproval()
        : null;
    const loginApproval =
      localLoginApproval ||
      (shared && shared.kind === 'sign_in' ? shared : null);
    const switchApproval =
      localSwitchApproval ||
      (shared && shared.kind === 'switch' ? shared : null);
    renderApprovalBanner($('login-pending'), loginApproval, paintPendingApprovals);
    renderApprovalBanner($('ob-switch-pending'), switchApproval, paintPendingApprovals);
  }

  function applyOnboardingIntent() {
    if (typeof currentQuery !== 'function') return;
    const q = currentQuery();
    const srv = q.get('server');
    targetLoginServer = srv !== null ? srv.trim() : '';
    if (repaintAuthFromIntent) repaintAuthFromIntent();
    const leaveId = q.get('leave');
    const focus = q.get('focus');
    if (leaveId) {
      pendingLeaveHighlight = leaveId;
      void refreshInvitations();
      return;
    }
    const behavior = scrollBehavior();
    if (focus === 'login') {
      const card = $('login-card');
      if (card && !card.hidden && typeof card.scrollIntoView === 'function') {
        card.scrollIntoView({ behavior, block: 'start' });
      }
      const btn = $('btn-login');
      if (btn && typeof btn.focus === 'function') btn.focus();
    } else if (focus === 'join') {
      const input = $('join-code');
      if (input && typeof input.focus === 'function') input.focus();
      const card = $('join-card');
      if (card && !card.hidden && typeof card.scrollIntoView === 'function') {
        card.scrollIntoView({ behavior, block: 'start' });
      }
    } else if (focus === 'held') {
      const card = $('held-card') || $('held-invitations');
      if (card && typeof card.scrollIntoView === 'function') {
        card.scrollIntoView({ behavior, block: 'start' });
      }
    }
  }

  document.addEventListener('DOMContentLoaded', () => {
    void prefillDeviceName();
    if (shouldRefreshInvitationsNow()) void refreshInvitations();
    const refreshInvBtn = $('refresh-invitations');
    if (refreshInvBtn) refreshInvBtn.addEventListener('click', refreshInvitations);

    const loginBtn = $('btn-login');
    const switchBtn = $('btn-switch-account');
    const obSignOutBtn = $('btn-ob-signout');
    loginWaiting = false;
    switchWaiting = false;

    function paintLoginBtn() {
      if (!loginBtn || loginBtn.disabled) return;
      if (loginWaiting) {
        loginBtn.textContent = t('ob.login.cancel', null, 'Cancel sign-in');
      } else if (reauthMode) {
        loginBtn.textContent = t('ob.login.reenrollBtn', null, 'Sign in to reconnect…');
      } else {
        loginBtn.textContent = t('ob.login.btn', null, 'Sign in…');
      }
    }

    function paintSwitchCard() {
      const card = $('ob-switch-card');
      const s = get ? get('status') : null;
      const auth = get ? get('auth') : null;
      const personal = isPersonalNow(s);
      if (card) card.hidden = !(personal && !reauthMode);
      const info = $('ob-switch-account-info');
      if (info && personal) {
        const email = auth && auth.account && auth.account.email ? auth.account.email : '';
        const name = (s && s.device_name) || '';
        info.textContent = email && name ? email + ' · ' + name : email || name || '';
      }
      if (switchBtn && !switchBtn.disabled) {
        switchBtn.textContent = switchWaiting
          ? t('ob.switch.cancel', null, 'Cancel switch')
          : t('ob.switch.btn', null, 'Switch account…');
      }
      if (obSignOutBtn) {
        obSignOutBtn.textContent = t('sb.account.signOut', null, 'Sign out…');
        obSignOutBtn.disabled = switchWaiting;
      }
    }

    function paintAuthAndStatus(s) {
      const st = s || (get ? get('status') : null);
      const auth = get ? get('auth') : null;
      const personal = isPersonalNow(st);
      const reauthPhase = Boolean(auth && auth.phase === 'reauthRequired');
      const hasPersonalEnrollment =
        personal ||
        reauthPhase ||
        Boolean(st && st.personal_enrolled === true);
      const needsReauth =
        reauthPhase ||
        Boolean(st && st.attention && st.attention_reason !== 'rollback_failed');
      reauthMode = hasPersonalEnrollment && needsReauth;

      const loginCard = $('login-card');
      if (loginCard) loginCard.hidden = personal && !needsReauth && !targetLoginServer;
      const note = $('login-reenroll-note');
      if (note) note.hidden = !reauthMode;
      const nameField = $('login-device-name-field');
      if (nameField) nameField.hidden = reauthMode;
      const name = $('device-name');
      if (name) {
        name.disabled = reauthMode;
        if (hasPersonalEnrollment && st && st.device_name && !name.matches(':focus')) {
          name.value = st.device_name;
        }
      }
      paintLoginBtn();
      paintSwitchCard();

      const joinName = $('join-device-name');
      if (joinName && st && st.device_name && !joinName.value) {
        joinName.value = st.device_name;
      }
    }
    repaintAuthFromIntent = () => paintAuthAndStatus();

    on('identityReset', () => {
      stopProgressPoll();
      loginOpSeq += 1;
      activeLoginOpId = null;
      switchOpSeq += 1;
      activeSwitchOpId = null;
      joinOpSeq += 1;
      invitesSeq += 1;
      loginWaiting = false;
      switchWaiting = false;
      targetLoginServer = '';
      if (loginBtn) loginBtn.disabled = false;
      if (switchBtn) switchBtn.disabled = false;
      enrollResultState = null;
      joinFeedbackState = null;
      lastJoinProgressRepaint = null;
      localLoginApproval = null;
      localSwitchApproval = null;
      lastGoodHeld = null;
      pendingLeaveHighlight = null;
      heldCardResults.clear();
      if (!preserveReloadNoticeAcrossReset) {
        heldReloadPendingState = null;
        heldReloadPendingRef = null;
        syncHeldWarnBanner();
      }
      const res = $('enroll-result');
      if (res) { res.hidden = true; res.replaceChildren(); }
      const prog = $('join-progress');
      if (prog) { prog.hidden = true; prog.replaceChildren(); }
      const jp = $('join-pending');
      if (jp) { jp.hidden = true; jp.replaceChildren(); }
      paintJoinFeedback();
      const jc = $('join-code');
      if (jc) jc.value = '';
      const dn = $('device-name');
      if (dn) dn.value = '';
      const jb = $('btn-join');
      if (jb) {
        jb.disabled = false;
        jb.textContent = t('ob.join.checkBtn', null, 'Review invitation');
      }
      paintPendingApprovals();
      paintAuthAndStatus();
      if (shouldRefreshInvitationsNow()) {
        void refreshInvitations();
      } else {
        setHeldWarn('');
        const heldEl = $('held-invitations');
        if (heldEl) heldEl.replaceChildren();
      }
    });

    function maybeAutoRefreshInvitations(snap, forceRefresh) {
      const modeNow = typeof appMode === 'function' ? appMode() : null;
      const st = get ? get('status') : null;
      const guestLegacy =
        !modeNow && st && st.personal_enrolled === false && (st.enrolled || st.has_invitations);
      const invCount = snap
        ? snap.invitations_count !== undefined && snap.invitations_count !== null
          ? snap.invitations_count
          : snap.guest_invite_count
        : null;
      const hasInvitesHint =
        modeNow === 'guest' ||
        guestLegacy ||
        (!modeNow && snap && (snap.phase === 'invitedOnly' || snap.has_invitations)) ||
        Boolean(
          snap &&
            (snap.has_invitations ||
              (typeof invCount === 'number' && invCount > 0)),
        );
      if (hasInvitesHint && !lastGoodHeld && invitesInFlight === 0) {
        void refreshInvitations();
        return;
      }
      if (
        !preserveReloadNoticeAcrossReset &&
        (forceRefresh || hasPendingHeldState()) &&
        !isDocHidden() &&
        shouldRefreshInvitationsNow() &&
        !hasUserOpenEditorOrConfirm() &&
        invitesInFlight === 0
      ) {
        void refreshInvitations();
      }
    }

    on('auth', (snap) => {
      const snapOpId =
        normalizeOpId(snap && snap.operation && snap.operation.op_id) ??
        normalizeOpId(snap && snap.operation && snap.operation.id) ??
        normalizeOpId(snap && snap.pending_op_id);
      if (snapOpId !== null && activeLoginOpId !== null && snapOpId !== activeLoginOpId) {
        loginOpSeq += 1;
        activeLoginOpId = null;
        localLoginApproval = null;
        loginWaiting = false;
        if (loginBtn) loginBtn.disabled = false;
      }
      if (snapOpId !== null && activeSwitchOpId !== null && snapOpId !== activeSwitchOpId) {
        switchOpSeq += 1;
        activeSwitchOpId = null;
        localSwitchApproval = null;
        switchWaiting = false;
        if (switchBtn) switchBtn.disabled = false;
      }
      let reloadJustCleared = false;
      if (
        heldReloadPendingState &&
        !preserveReloadNoticeAcrossReset &&
        snap &&
        snap.reload_pending === false
      ) {
        const isNewer =
          !heldReloadPendingRef ||
          snap.auth_epoch > heldReloadPendingRef.epoch ||
          (snap.auth_epoch === heldReloadPendingRef.epoch && snap.revision > heldReloadPendingRef.rev);
        if (isNewer) {
          heldReloadPendingState = null;
          heldReloadPendingRef = null;
          reloadJustCleared = true;
          syncHeldWarnBanner();
        }
      }
      paintAuthAndStatus();
      paintPendingApprovals();
      maybeAutoRefreshInvitations(snap, reloadJustCleared);
    });
    on('status', (s) => {
      paintAuthAndStatus(s);
      maybeAutoRefreshInvitations(null, false);
    });

    on('deviceView', () => {
      // Keep live status pills on held cards fresh without rebuilding open editors.
      refreshHeldLiveBadges();
    });

    if (obSignOutBtn) {
      obSignOutBtn.addEventListener('click', () => {
        if (window.MeshHarbor.openSignOutDialog) {
          void window.MeshHarbor.openSignOutDialog();
        }
      });
    }

    if (switchBtn) {
      switchBtn.addEventListener('click', async () => {
        if (switchWaiting) {
          switchBtn.disabled = true;
          const cancelOpId =
            normalizeOpId(activeSwitchOpId) ??
            normalizeOpId(localSwitchApproval && localSwitchApproval.opId);
          try { await invoke('cmd_login_cancel', cancelOpId !== null ? { opId: cancelOpId } : {}); } catch (_) {}
          return;
        }
        const s = get ? get('status') : null;
        const deviceName = (s && s.device_name) || '';
        const mySeq = ++switchOpSeq;
        const epoch = epochNow();
        activeSwitchOpId = null;
        let opId = null;
        switchBtn.disabled = true;
        switchBtn.textContent = t('ob.login.starting', null, 'Starting…');
        try {
          const started = await invoke('cmd_switch_account_start', { deviceName });
          opId = normalizeOpId(started && started.op_id);
          if (mySeq !== switchOpSeq || epoch !== epochNow()) {
            if (opId !== null) void invoke('cmd_login_cancel', { opId }).catch(() => {});
            return;
          }
          activeSwitchOpId = opId;
          localSwitchApproval = {
            opId,
            kind: 'switch',
            userCode: (started && started.user_code) || '',
            verificationUrl: (started && (started.url || started.verification_url)) || '',
            browserOpenFailed: Boolean(
              started && (started.opened === false || started.browser_open_failed === true),
            ),
            copyFeedback: null,
          };
          paintPendingApprovals();
          switchWaiting = true;
          switchBtn.disabled = false;
          paintSwitchCard();
          const waitPayload = opId !== null ? { deviceName, opId } : { deviceName };
          const snap = await invoke('cmd_switch_account_wait', waitPayload);
          if (mySeq !== switchOpSeq || epoch !== epochNow() || (opId !== null && activeSwitchOpId !== opId)) {
            return;
          }
          localSwitchApproval = null;
          activeSwitchOpId = null;
          paintPendingApprovals();
          const snapCandidate =
            snap && typeof snap === 'object' && snap.snapshot && typeof snap.snapshot === 'object'
              ? snap.snapshot
              : snap;
          if (
            snapCandidate &&
            typeof snapCandidate === 'object' &&
            typeof snapCandidate.revision === 'number' &&
            window.MeshHarbor.applyAuthSnapshot
          ) {
            window.MeshHarbor.applyAuthSnapshot(snapCandidate);
          } else {
            if (window.MeshHarbor.refreshAccountState) await window.MeshHarbor.refreshAccountState();
            void refreshStatus();
          }
          if (window.MeshHarbor.refreshDeviceView) void window.MeshHarbor.refreshDeviceView();
          void refreshInvitations();
          const who =
            (snapCandidate && snapCandidate.account && snapCandidate.account.email) ||
            (snapCandidate && snapCandidate.status && snapCandidate.status.device_name) ||
            '';
          showSwitched(who);
        } catch (e) {
          if (mySeq !== switchOpSeq || epoch !== epochNow() || (opId !== null && activeSwitchOpId !== opId)) {
            return;
          }
          localSwitchApproval = null;
          activeSwitchOpId = null;
          paintPendingApprovals();
          if (!String(e || '').toLowerCase().includes('cancel')) {
            showError(formatErr(e, 'switch'));
          }
        } finally {
          if (mySeq === switchOpSeq) {
            switchWaiting = false;
            switchBtn.disabled = false;
            paintSwitchCard();
            syncLoginInteractiveLease();
          }
        }
      });
    }

    let invCountdownTimer = null;

    function isDocHidden() {
      return (
        typeof document !== 'undefined' &&
        (document.hidden === true || document.visibilityState === 'hidden')
      );
    }

    function stopInvCountdownTimer() {
      if (invCountdownTimer !== null) {
        clearInterval(invCountdownTimer);
        invCountdownTimer = null;
      }
    }

    function syncInvCountdownTimer() {
      const onOnboarding =
        typeof currentView === 'function' && currentView() === 'onboarding';
      if (!onOnboarding || isDocHidden()) {
        stopInvCountdownTimer();
        return;
      }
      if (invCountdownTimer !== null) return;
      // Keep countdowns fresh every 60s ONLY while actively viewing onboarding and visible.
      invCountdownTimer = setInterval(() => {
        if (isDocHidden()) {
          stopInvCountdownTimer();
          return;
        }
        if (window.MeshHarbor.currentView && window.MeshHarbor.currentView() === 'onboarding') {
          if (!hasUserOpenEditorOrConfirm()) void refreshInvitations();
        } else {
          stopInvCountdownTimer();
        }
      }, 60_000);
    }

    document.addEventListener('meshharbor:daemon-events', (ev) => {
      const detail = ev && ev.detail;
      if (!detail) return;
      const relevant = Boolean(
        detail.config ||
        detail.reconnected ||
        (detail.status && hasPendingHeldState()),
      );
      if (!relevant) return;
      if (!isDocHidden() && shouldRefreshInvitationsNow() && !hasUserOpenEditorOrConfirm()) {
        void refreshInvitations();
      }
    });

    document.addEventListener('meshharbor:view', (ev) => {
      if (ev.detail === 'onboarding') {
        void refreshInvitations();
        applyOnboardingIntent();
        syncInvCountdownTimer();
      } else {
        stopProgressPoll();
        stopInvCountdownTimer();
      }
    });
    document.addEventListener('visibilitychange', () => {
      if (isDocHidden()) {
        stopInvCountdownTimer();
      } else {
        syncInvCountdownTimer();
      }
    });
    if (typeof currentView === 'function' && currentView() === 'onboarding') {
      applyOnboardingIntent();
      syncInvCountdownTimer();
    }

    // Device login flow (first-time sign-in and browser-based re-auth recovery).
    if (loginBtn) loginBtn.addEventListener('click', async () => {
      if (loginWaiting) {
        loginBtn.disabled = true;
        const cancelOpId =
          normalizeOpId(activeLoginOpId) ??
          normalizeOpId(localLoginApproval && localLoginApproval.opId);
        try { await invoke('cmd_login_cancel', cancelOpId !== null ? { opId: cancelOpId } : {}); } catch (_) {}
        return;
      }
      const nameEl = $('device-name');
      let deviceName = ((nameEl && nameEl.value) || '').trim();
      if (!reauthMode && !targetLoginServer && !deviceName) {
        showErrorKey('ob.login.fillDeviceName', null, 'Fill in the device name first.');
        return;
      }
      const wasReauth = reauthMode;
      const mySeq = ++loginOpSeq;
      const epoch = epochNow();
      activeLoginOpId = null;
      let opId = null;
      const q = typeof currentQuery === 'function' ? currentQuery() : null;
      const qServer = q && typeof q.get === 'function' ? String(q.get('server') || '').trim() : '';
      const defaultSrv = typeof getDefaultServerUrl === 'function' ? getDefaultServerUrl() : '';
      const profiles =
        typeof window.MeshHarbor.savedProfiles === 'function' ? window.MeshHarbor.savedProfiles() : [];
      const activeProf =
        profiles.find((p) => p && (p.active || p.is_active)) ||
        profiles.find((p) => p && p.credential_state === 'reauthRequired') ||
        null;
      const stNow = get ? get('status') : null;
      const authNow = get ? get('auth') : null;
      const reauthServer =
        (activeProf && typeof activeProf.server_url === 'string' && activeProf.server_url.trim()) ||
        (authNow && typeof authNow.server_url === 'string' && authNow.server_url.trim()) ||
        (authNow && authNow.account && typeof authNow.account.server_url === 'string' && authNow.account.server_url.trim()) ||
        (stNow && typeof stNow.server_url === 'string' && stNow.server_url.trim()) ||
        '';
      const server = targetLoginServer || qServer || (wasReauth ? reauthServer : defaultSrv) || '';
      loginBtn.disabled = true;
      loginBtn.textContent = t('ob.login.starting', null, 'Starting…');
      if (!deviceName) {
        const preferredName = (activeProf && activeProf.device_name) || (stNow && stNow.device_name) || '';
        deviceName =
          typeof window.MeshHarbor.resolveDeviceName === 'function'
            ? await window.MeshHarbor.resolveDeviceName(preferredName, { reauth: wasReauth })
            : preferredName || (await invoke('cmd_default_device_name').catch(() => '')) || 'this-device';
        if (mySeq !== loginOpSeq || epoch !== epochNow()) return;
      }
      try {
        const started = await invoke('cmd_login_start', { server, deviceName });
        opId = normalizeOpId(started && started.op_id);
        if (mySeq !== loginOpSeq || epoch !== epochNow()) {
          if (opId !== null) void invoke('cmd_login_cancel', { opId }).catch(() => {});
          return;
        }
        activeLoginOpId = opId;
        localLoginApproval = {
          opId,
          kind: 'sign_in',
          userCode: (started && started.user_code) || '',
          verificationUrl: (started && (started.url || started.verification_url)) || '',
          browserOpenFailed: Boolean(
            started && (started.opened === false || started.browser_open_failed === true),
          ),
          copyFeedback: null,
        };
        paintPendingApprovals();
        loginWaiting = true;
        loginBtn.disabled = false;
        paintLoginBtn();
        const waitPayload = opId !== null ? { deviceName, opId } : { deviceName };
        const s = await invoke('cmd_login_wait', waitPayload);
        if (mySeq !== loginOpSeq || epoch !== epochNow() || (opId !== null && activeLoginOpId !== opId)) {
          return;
        }
        localLoginApproval = null;
        activeLoginOpId = null;
        paintPendingApprovals();
        if (window.MeshHarbor.refreshAccountState) await window.MeshHarbor.refreshAccountState();
        if (wasReauth) {
          showReEnrolled();
        } else {
          showEnrolled(s);
        }
        void refreshStatus();
        if (window.MeshHarbor.refreshDeviceView) void window.MeshHarbor.refreshDeviceView();
        void refreshInvitations();
      } catch (e) {
        if (mySeq !== loginOpSeq || epoch !== epochNow() || (opId !== null && activeLoginOpId !== opId)) {
          return;
        }
        localLoginApproval = null;
        activeLoginOpId = null;
        paintPendingApprovals();
        if (!String(e).includes('sign-in cancelled')) {
          showError(formatErr(e, 'login'));
        }
      } finally {
        if (mySeq === loginOpSeq) {
          loginWaiting = false;
          loginBtn.disabled = false;
          paintLoginBtn();
          syncLoginInteractiveLease();
        }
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
          'ob.join.ambiguousCode',
          null,
          'Multiple 8-digit numbers were found — paste only the invite code (like 1234-5678).',
        );
        return;
      }
      if (!parsed.code) {
        showJoinFeedback(
          'error',
          'ob.join.badCode',
          null,
          'An invite code is 8 digits, like 1234-5678.',
        );
        return;
      }
      const code = parsed.code;
      if (joinInput) joinInput.value = code;
      showJoinFeedback('', '');
      stopProgressPoll();
      lastJoinProgressRepaint = null;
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
      const myJoinSeq = ++joinOpSeq;
      const epoch = epochNow();
      joinBtn.disabled = true;
      joinBtn.textContent = t('ob.join.checking', null, 'Checking…');
      let p;
      try {
        p = await invoke('cmd_join_preview', { code });
        if (myJoinSeq !== joinOpSeq || epoch !== epochNow()) return;
        if (!p.features_supported) {
          showJoinFeedback(
            'error',
            'ob.join.unsupportedServer',
            null,
            'Update the server first: it cannot enforce selected invitation features.',
          );
          joinBtn.disabled = false;
          joinBtn.textContent = t('ob.join.checkBtn', null, 'Review invitation');
          return;
        }
      } catch (e) {
        if (myJoinSeq !== joinOpSeq || epoch !== epochNow()) return;
        showJoinFeedback('error', formatErr(e, 'join_preview'));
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
      const until = fmtLocaleDateTime(p.access_until_ms);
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
        const acceptEpoch = epochNow();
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
          if (myJoinSeq !== joinOpSeq || acceptEpoch !== epochNow()) return;
          reset();
          if (joinInput) joinInput.value = '';
          if (!window.MeshHarbor.currentView || window.MeshHarbor.currentView() === 'onboarding') {
            startJoinProgressTracker(res || {}, p);
          }
          if (window.MeshHarbor.refreshAccountState) void window.MeshHarbor.refreshAccountState();
          void refreshStatus();
          if (window.MeshHarbor.refreshDeviceView) void window.MeshHarbor.refreshDeviceView();
          void refreshInvitations();
        } catch (e) {
          if (myJoinSeq !== joinOpSeq || acceptEpoch !== epochNow()) return;
          reset();
          if (isElevationCancelledError(e)) {
            showJoinFeedback(
              'warn',
              'ob.invite.elevationCancelled',
              null,
              'Administrator approval was cancelled. Approve the system prompt to grant access on this device.',
            );
          } else {
            showJoinFeedback('error', formatErr(e, 'join'));
          }
        }
      });
    });

    document.addEventListener('meshharbor:lang', () => {
      paintLoginBtn();
      paintSwitchCard();
      paintPendingApprovals();
      paintEnrollResult();
      paintJoinFeedback();
      paintHeldWarn();
      if (lastJoinProgressRepaint) lastJoinProgressRepaint();
      if (joinBtn && !joinBtn.disabled) {
        joinBtn.textContent = t('ob.join.checkBtn', null, 'Review invitation');
      }
      if (lastGoodHeld) {
        if (!hasUserOpenEditorOrConfirm()) {
          renderHeldList(lastGoodHeld);
        }
      }
      refreshHeldLiveBadges();
      refreshHeldCardResults();
      void refreshInvitations();
    });

    // Expose pure helpers for headless regression tests.
    window.MeshHarbor._inviteHelpers = { extractInviteCode, formatTypedCode };
  });
})();
