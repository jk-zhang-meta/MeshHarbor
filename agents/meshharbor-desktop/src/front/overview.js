// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
/*
 * Overview view: this device's identity + health at a glance, the exit-node
 * card (P5), what this device can encode and where dropped files land
 * (FR-84 D4), and the update check/apply flow.
 *
 * Renders from the central store (app.js polls `cmd_status` + `cmd_device_view`).
 * The one poll of its own is the encoder card's, and only while the service
 * has not probed yet. All dynamic strings land via textContent.
 */
(function () {
  'use strict';
  const { $, invoke, show, hide, setText, on, get, isPersonalSignedIn, isInvitedOnly, isGuestMode, hasActiveInvitations, isAutoGuestMode, navigate, currentView, formatDisplayVersion } = window.MeshHarbor;
  function formatUpdateVersion(raw) {
    if (!raw) return '';
    const stripped = String(raw).trim().replace(/^agent-v/i, '').trim();
    if (!stripped) return '';
    const d =
      typeof formatDisplayVersion === 'function'
        ? formatDisplayVersion(stripped)
        : stripped
            .replace(/^v/i, '')
            .replace(/^([1-9]\d*)\.0\.0$/, '$1')
            .replace(/^([1-9]\d*\.[1-9]\d*)\.0$/, '$1');
    return /^[1-9]\d*(\.\d+)*$/.test(d) ? 'v' + d : d;
  }
  function fmtVer(raw) {
    return raw ? formatUpdateVersion(raw) : '—';
  }
  const t = (key, params, fallback) =>
    window.MeshHarborI18n ? window.MeshHarborI18n.t(key, params) : fallback;

  function modeNow(s) {
    if (typeof window.MeshHarbor.appMode === 'function') {
      return window.MeshHarbor.appMode();
    }
    const st = s !== undefined ? s : get('status');
    if (signedInNow(st)) return 'signedIn';
    if (invitedOnlyNow(st)) return 'guest';
    return st ? 'idle' : 'booting';
  }

  function epochNow() {
    return typeof get === 'function' ? get('authEpoch') : 0;
  }

  function formatErr(err, fallbackOp) {
    if (typeof window.MeshHarbor.formatGuiError === 'function') {
      return window.MeshHarbor.formatGuiError(err, fallbackOp);
    }
    return String(err && err.message ? err.message : err);
  }

  function signedInNow(s) {
    if (typeof isPersonalSignedIn === 'function') return Boolean(isPersonalSignedIn(s));
    const st = s !== undefined ? s : get('status');
    if (!st) return false;
    if (typeof st.personal_enrolled === 'boolean') return st.personal_enrolled;
    return Boolean(st.enrolled);
  }

  function invitedOnlyNow(s) {
    return Boolean(isInvitedOnly ? isInvitedOnly(s) : s && (s.is_guest || s.enrolled) && s.personal_enrolled === false);
  }

  function autoGuestNow(s) {
    if (lastOverviewGrants.length > 0) return false;
    if (typeof isAutoGuestMode === 'function') {
      return Boolean(isAutoGuestMode(s));
    }
    const st = s !== undefined ? s : get('status');
    const dv = get ? get('deviceView') : null;
    const guest = typeof isGuestMode === 'function'
      ? Boolean(isGuestMode(st, dv))
      : Boolean((st && st.is_guest === true) || (dv && dv.status && dv.status.is_guest === true));
    if (!guest) return false;
    if (typeof hasActiveInvitations === 'function') return !hasActiveInvitations(st, dv);
    return !(st && st.has_invitations === true);
  }

  let routesActive = null; // painted by tunnels.js via the shared event below
  let grantHintActive = false;
  let encSeq = 0;
  let filesSeq = 0;
  let permSeq = 0;
  let grantSeq = 0;
  let updateSeq = 0;
  let ovLeavePendingId = null;
  const leavingGrantIds = new Set();
  let guestSessions = [];
  let guestSessionsSeq = 0;
  let guestDisconnectBusy = false;
  let guestViewerEls = null;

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

  function isGrantOrgConnected(grantAgentId, grant, dv) {
    const st = dv && dv.available ? dv.status : null;
    if (!st) return false;
    const orgs = Array.isArray(st.orgs) ? st.orgs : [];
    const aid = (grant && grant.agent_id) || grantAgentId || null;
    if (aid) {
      const exact = orgs.find((o) => o && o.agent_id === aid);
      if (exact) return Boolean(exact.connected);
      // Only treat primary st.connected as this grant's connection when this
      // exact temporary grant IS the daemon's primary (invited-only mode).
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

  function resetOverviewState() {
    ovInvSeq += 1;
    encSeq += 1;
    filesSeq += 1;
    permSeq += 1;
    grantSeq += 1;
    updateSeq += 1;
    stopEncPoll();
    stopUpdatePoll();
    routesActive = null;
    grantHintActive = false;
    grantAskedAt = 0;
    lastOverviewGrants = [];
    lastDaemonKey = null;
    encLast = null;
    filesView = null;
    lastUpdateInfo = null;
    updateRestartTarget = null;
    updateRestartStartedAt = 0;
    ovLeavePendingId = null;
    leavingGrantIds.clear();
    guestSessionsSeq += 1;
    guestSessions = [];
    guestDisconnectBusy = false;
    paintGuestViewer();
    filesMsg('', false);
    hide($('ov-btn-open-web'));
    hide($('ov-open-web-actions'));
    hide($('ov-counts-label'));
    hide($('ov-counts'));
    hide($('ov-exit-card'));
    hide($('ov-dns-label'));
    hide($('ov-dns'));
    hide($('ov-grant-system'));
    hide($('ov-permissions'));
    hide($('ov-enc-matrix'));
    hide($('ov-enc-foot'));
    hide($('ov-enc-denied'));
    hide($('ov-enc-raw'));
    hide($('ov-update-ready-banner'));
    hide($('ov-update-progress'));
    hide($('btn-apply-update'));
    setText('ov-enc-note', '');
    setText('ov-files-note', '');
    setText('ov-update-status', '');
    grantMsg('', false);
    pushOutput('');
    setText('ov-name', '—');
    setText('ov-ip', '—');
    setText('ov-server', '—');
    setText('ov-counts', '—');
    const retire = $('ov-attention-retire');
    if (retire) retire.disabled = false;
    const retireMsg = $('ov-attention-action-msg');
    if (retireMsg) {
      retireMsg.hidden = true;
      retireMsg.textContent = '';
    }
    const invList = $('ov-invites-list');
    if (invList) invList.replaceChildren();
    hide($('ov-invites-card'));
    const idleList = $('ov-idle-saved-list');
    if (idleList) idleList.replaceChildren();
    hide($('ov-idle-saved-profiles'));
  }

  function paintIdleSavedProfiles() {
    const wrap = $('ov-idle-saved-profiles');
    const list = $('ov-idle-saved-list');
    if (!wrap || !list) return;
    const profiles =
      typeof window.MeshHarbor.savedProfiles === 'function' ? window.MeshHarbor.savedProfiles() : [];
    list.replaceChildren();
    if (!profiles.length) {
      hide(wrap);
      return;
    }
    show(wrap);
    const multi = profiles.length > 1;
    for (const p of profiles) {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'ov-saved-profile-row';
      btn.dataset.profileId = p.profile_id || '';

      const avatar = document.createElement('span');
      avatar.className = 'sb-profile-avatar';
      avatar.setAttribute('aria-hidden', 'true');
      const disp = (p.label || p.email || p.device_name || 'U').trim();
      avatar.textContent = (disp.charAt(0) || 'U').toUpperCase();

      const meta = document.createElement('span');
      meta.className = 'ov-saved-profile-meta';
      const title = document.createElement('strong');
      title.textContent = disp;
      meta.appendChild(title);

      let subText = '';
      if (typeof window.MeshHarbor.profileSubline === 'function') {
        subText = window.MeshHarbor.profileSubline(p, multi, profiles);
      } else {
        const subParts = [];
        const orgOrTenant = (p.org_name && p.org_name.trim()) || (p.tenant_id && p.tenant_id.trim()) || '';
        if (orgOrTenant && orgOrTenant !== disp) subParts.push(orgOrTenant);
        if (p.email && p.email !== disp && !subParts.includes(p.email)) subParts.push(p.email);
        if ((multi || !subParts.length) && p.server_host) subParts.push(p.server_host);
        subText = subParts.join(' · ');
      }
      if (subText) {
        const sub = document.createElement('span');
        sub.className = 'muted small';
        sub.textContent = subText;
        meta.appendChild(sub);
      }

      const action = document.createElement('span');
      action.className = 'chip chip-muted';
      const needsBrowser = p.credential_state === 'reauthRequired' || !p.has_saved_credentials;
      action.textContent = needsBrowser
        ? t('idle.signInToSaved', null, 'Sign in')
        : t('idle.openSaved', null, 'Continue');

      btn.append(avatar, meta, action);
      btn.addEventListener('click', () => {
        if (typeof window.MeshHarbor.switchProfile === 'function') {
          void window.MeshHarbor.switchProfile(p.profile_id).catch(() => {});
        }
      });
      list.appendChild(btn);
    }
  }

  function paintReauthCard(s) {
    const attn = $('ov-attention');
    if (!attn) return;
    show(attn);
    const mode = modeNow(s);
    const isRollback = Boolean(s && s.attention_reason === 'rollback_failed');
    const auth = get ? get('auth') : null;
    const acct = auth && auth.account ? auth.account : null;
    const profiles =
      typeof window.MeshHarbor.savedProfiles === 'function' ? window.MeshHarbor.savedProfiles() : [];
    const activeProf = profiles.find((p) => p && (p.is_active || p.active)) || null;
    const orgName =
      (acct && (acct.org_name || acct.email)) ||
      (activeProf && (activeProf.org_name || activeProf.label || activeProf.email)) ||
      (s && s.server_url) ||
      '';
    const titleEl = $('ov-reauth-title');
    const chipEl = attn.querySelector ? attn.querySelector('.chip') : null;
    const titleText = isRollback
      ? t('reauth.rollbackTitle', null, 'Configuration rollback failed')
      : t('reauth.title', null, 'Sign in again');
    if (titleEl) titleEl.textContent = titleText;
    if (chipEl) chipEl.textContent = titleText;

    const reauthBody = $('ov-reauth-org-body');
    if (reauthBody) {
      if (isRollback) {
        reauthBody.textContent = t(
          'reauth.rollbackBody',
          null,
          'The previous configuration change could not be rolled back cleanly. Sign in again or review device settings.',
        );
      } else {
        reauthBody.textContent = orgName
          ? t(
              'reauth.body',
              { organization: orgName },
              'This device lost access to ' + orgName + '. Sign in again to reconnect.',
            )
          : t(
              'reauth.bodyGeneric',
              null,
              'This device lost access to your account. Sign in again to reconnect.',
            );
      }
    }
    const rawAttnMsg = s && s.attention_message ? String(s.attention_message).trim() : '';
    const hasLeaky = window.MeshHarbor && typeof window.MeshHarbor.hasLeakyRawError === 'function'
      ? window.MeshHarbor.hasLeakyRawError
      : () => false;
    const parseGui = window.MeshHarbor && typeof window.MeshHarbor.parseGuiError === 'function'
      ? window.MeshHarbor.parseGuiError
      : () => null;
    const msgEl = $('ov-attention-msg');
    if (msgEl) {
      let safeMsg = '';
      if (rawAttnMsg) {
        safeMsg =
          parseGui(rawAttnMsg) || hasLeaky(rawAttnMsg) || /[\\/]/.test(rawAttnMsg)
            ? formatErr(rawAttnMsg, isRollback ? 'rollback' : 'reauth')
            : rawAttnMsg;
      } else if (!isRollback) {
        safeMsg = t('err.reauthRequired', null, 'The saved credentials couldn’t be opened. Sign in again.');
      }
      msgEl.textContent = safeMsg;
      msgEl.hidden = !safeMsg;
    }
    const rawAttn = s && s.attention ? String(s.attention).trim() : '';
    const isRawPath = Boolean(rawAttn && (/^[A-Za-z]:[\\/]/.test(rawAttn) || rawAttn.includes('/') || rawAttn.includes('\\')));
    const safeDetail = isRawPath
      ? (s && s.attention_reason ? String(s.attention_reason).trim() : '')
      : parseGui(rawAttn) || hasLeaky(rawAttn)
        ? formatErr(rawAttn, 'reauth')
        : rawAttn;
    setText('ov-attention-path', safeDetail);
    const details = $('ov-attention-details');
    if (details) details.hidden = !safeDetail;
    const reenroll = $('ov-attention-reenroll');
    if (reenroll) {
      const hasPrimarySignin = Boolean($('ov-reauth-signin-btn'));
      reenroll.hidden = isRollback || mode === 'reauthRequired' || hasPrimarySignin;
    }
    const retire = $('ov-attention-retire');
    if (retire) retire.hidden = !(s && s.attention_reason === 'auth_rejected' && s.has_invitations);
  }

  function serviceKindLabel(s) {
    if (!s) return '—';
    if (s.service_kind === 'scmService') {
      return s.service_running
        ? t('ov.device.serviceSystemRunning', null, 'System service · running')
        : t('ov.device.serviceSystemStopped', null, 'System service · stopped');
    }
    if (s.service_kind === 'scheduledTask') {
      return s.service_running
        ? t('ov.device.serviceUserRunning', null, 'Per-user auto-start · running')
        : t('ov.device.serviceUser', null, 'Per-user auto-start');
    }
    return t('ov.device.serviceNotInstalled', null, 'not installed');
  }

  function setEnrolledCardsVisible(visible) {
    const ids = ['ov-device-card', 'ov-enc-card', 'ov-files-card'];
    for (const id of ids) {
      const el = $(id);
      if (el) el.hidden = !visible;
    }
    if (!visible) hide($('ov-exit-card'));
  }

  function autoGuestConnState(dv) {
    const view = dv !== undefined ? dv : (get ? get('deviceView') : null);
    if (!view) return 'connecting';
    if (!view.available) return 'offline';
    const st = view.status || {};
    const tempOrgOnline =
      Array.isArray(st.orgs) && st.orgs.some((o) => o && o.temporary && o.connected);
    return tempOrgOnline || st.connected ? 'connected' : 'connecting';
  }

  function paintGuestCardChrome(autoGuest, dv) {
    const guestTitle = $('ov-guest-title');
    const guestSubtitle = $('ov-guest-subtitle');
    const guestNote = $('ov-guest-signin-note');
    const guestSignInBtn = $('ov-guest-signin-btn');
    const guestJoinBtn = $('ov-guest-join-btn');
    const guestChip = $('ov-guest-status-chip');
    if (autoGuest) {
      const connState = autoGuestConnState(dv);
      if (guestTitle) guestTitle.textContent = t('guest.autoTitle', null, 'Guest Mode');
      if (guestSubtitle) {
        guestSubtitle.textContent =
          connState === 'connected'
            ? t(
                'guest.autoSubtitle',
                null,
                'This device is connected in Guest mode. Sign in anytime to add it to your account, or accept an invitation code.',
              )
            : connState === 'offline'
              ? t(
                  'guest.autoSubtitleOffline',
                  null,
                  'This device is registered in Guest mode, but the background service is offline. Sign in to use your account or accept an invitation.',
                )
              : t(
                  'guest.autoSubtitlePending',
                  null,
                  'This device is registered in Guest mode and connecting. Sign in to use your account or accept an invitation.',
                );
      }
      if (guestNote) guestNote.hidden = true;
      if (guestSignInBtn) {
        guestSignInBtn.textContent = t('guest.autoSignInAction', null, 'Sign in');
        guestSignInBtn.className = 'primary';
      }
      if (guestJoinBtn) {
        guestJoinBtn.textContent = t('guest.autoJoinAction', null, 'Accept invite');
        guestJoinBtn.className = 'secondary';
      }
      if (guestChip) {
        guestChip.textContent =
          connState === 'connected'
            ? t('guest.modeChip', null, 'Guest')
            : connState === 'offline'
              ? t('conn.serviceOffline', null, 'Service offline')
              : t('guest.autoConnecting', null, 'Guest · Connecting…');
        guestChip.className =
          connState === 'connected'
            ? 'chip chip-guest'
            : connState === 'offline'
              ? 'chip chip-muted'
              : 'chip chip-warn';
      }
    } else {
      if (guestTitle) guestTitle.textContent = t('guest.title', null, 'Guest Access');
      if (guestSubtitle) {
        guestSubtitle.textContent = t(
          'guest.subtitle',
          null,
          'This device currently has temporary access through an invitation.',
        );
      }
      if (guestNote) {
        guestNote.hidden = false;
        guestNote.textContent = t(
          'guest.signInConsequence',
          null,
          'Signing in will pause guest access and end guest sessions on this device.',
        );
      }
      if (guestSignInBtn) {
        guestSignInBtn.textContent = t('guest.signInAction', null, 'Sign in to account');
        guestSignInBtn.className = 'tinted';
      }
      if (guestJoinBtn) {
        guestJoinBtn.textContent = t('guest.joinAnother', null, 'Join with Invite Code');
        guestJoinBtn.className = 'secondary';
      }
      if (guestChip) {
        guestChip.className = 'chip chip-guest';
      }
    }
    const chip = $('ov-enrolled-chip');
    if (chip) {
      chip.textContent = autoGuest
        ? t('guest.modeChip', null, 'Guest')
        : t('ov.device.invitedOnly', null, 'Invited-only');
      chip.className = autoGuest ? 'chip chip-guest' : 'chip chip-warn';
    }
  }

  function paintStatus(s) {
    const mode = modeNow(s);
    const signedIn = mode === 'signedIn';
    const invitedOnly = mode === 'guest';

    if (mode !== 'guest') {
      guestSessionsSeq += 1;
      guestSessions = [];
      guestDisconnectBusy = false;
    }

    if (mode === 'booting') {
      hide($('ov-idle-hero'));
      hide($('ov-idle-saved-profiles'));
      hide($('ov-not-enrolled'));
      hide($('ov-invited-only'));
      hide($('ov-attention'));
      hide($('ov-grant-system'));
      hide($('ov-permissions'));
      hide($('ov-invites-card'));
      setEnrolledCardsVisible(false);
      stopEncPoll();
      return;
    }

    if (mode === 'idle') {
      show($('ov-idle-hero'));
      paintIdleSavedProfiles();
      hide($('ov-not-enrolled'));
      hide($('ov-invited-only'));
      hide($('ov-attention'));
      hide($('ov-grant-system'));
      hide($('ov-permissions'));
      hide($('ov-invites-card'));
      setEnrolledCardsVisible(false);
      stopEncPoll();
      const chip = $('ov-enrolled-chip');
      if (chip) {
        chip.textContent = t('ov.device.notEnrolled', null, 'Not signed in');
        chip.className = 'chip chip-muted';
      }
      const openWebActions = $('ov-open-web-actions');
      const openWebBtn = $('ov-btn-open-web');
      if (openWebActions) openWebActions.hidden = true;
      if (openWebBtn) openWebBtn.hidden = true;
      hide($('ov-dns-label'));
      hide($('ov-dns'));
      setText('ov-server', '—');
      setText('ov-name', '—');
      setText('ov-ip', '—');
      setText('ov-link', t('ov.device.linkNotSignedIn', null, 'Not signed in'));
      if (s) {
        setText('ov-app-version', fmtVer(s.agent_version));
        setText('ov-service', serviceKindLabel(s));
      }
      paintCounts(null);
      return;
    }

    if (mode === 'reauthRequired') {
      hide($('ov-idle-hero'));
      hide($('ov-idle-saved-profiles'));
      hide($('ov-not-enrolled'));
      hide($('ov-invited-only'));
      hide($('ov-grant-system'));
      hide($('ov-permissions'));
      hide($('ov-invites-card'));
      setEnrolledCardsVisible(false);
      stopEncPoll();
      paintReauthCard(s);
      paintCounts(null);
      return;
    }

    if (mode === 'guest') {
      hide($('ov-idle-hero'));
      hide($('ov-idle-saved-profiles'));
      hide($('ov-not-enrolled'));
      hide($('ov-attention'));
      hide($('ov-grant-system'));
      hide($('ov-permissions'));
      show($('ov-invited-only'));
      setEnrolledCardsVisible(false);
      stopEncPoll();
      const autoGuest = autoGuestNow(s);
      paintGuestCardChrome(autoGuest, get('deviceView'));
      const openWebActions = $('ov-open-web-actions');
      const openWebBtn = $('ov-btn-open-web');
      if (openWebActions) openWebActions.hidden = true;
      if (openWebBtn) openWebBtn.hidden = true;
      hide($('ov-dns-label'));
      hide($('ov-dns'));
      if (s) {
        setText('ov-server', s.server_url || '—');
        if (!get('deviceView') || !get('deviceView').available) {
          setText('ov-name', s.device_name || '—');
        }
        setText('ov-app-version', fmtVer(s.agent_version));
        setText('ov-service', serviceKindLabel(s));
      }
      paintCounts(get('deviceView'));
      paintGuestViewer();
      void refreshGuestSessions();
      void refreshOverviewInvites();
      return;
    }

    // mode === 'signedIn'
    if (!s) return;
    hide($('ov-idle-hero'));
    hide($('ov-idle-saved-profiles'));
    hide($('ov-not-enrolled'));
    hide($('ov-invited-only'));
    setEnrolledCardsVisible(true);

    if (s.attention) {
      paintReauthCard(s);
    } else {
      hide($('ov-attention'));
    }

    const chip = $('ov-enrolled-chip');
    if (chip) {
      chip.textContent = t('ov.device.enrolled', null, 'Enrolled');
      chip.className = 'chip chip-ok';
    }

    const openWebActions = $('ov-open-web-actions');
    const openWebBtn = $('ov-btn-open-web');
    if (openWebActions) openWebActions.hidden = false;
    if (openWebBtn) openWebBtn.hidden = false;

    setText('ov-server', s.server_url || '—');
    if (!get('deviceView') || !get('deviceView').available) {
      setText('ov-name', s.device_name || '—');
    }
    setText('ov-app-version', fmtVer(s.agent_version));
    setText('ov-service', serviceKindLabel(s));
    paintCounts(get('deviceView'));
    if (s.has_invitations) {
      void refreshOverviewInvites();
    } else {
      lastOverviewGrants = [];
      hide($('ov-invites-card'));
    }
  }

  let ovInvSeq = 0;
  let lastOverviewGrants = [];

  function fmtRemainingShort(untilMs) {
    const secs = Math.max(0, Math.floor((untilMs - Date.now()) / 1000));
    if (secs <= 0) return t('ob.time.expired', null, 'Expired');
    const d = Math.floor(secs / 86400);
    const h = Math.floor((secs % 86400) / 3600);
    const m = Math.floor((secs % 3600) / 60);
    if (d >= 1) return t('ob.time.dh', { d, h }, d + 'd ' + h + 'h');
    if (h >= 1) return t('ob.time.hm', { h, m }, h + 'h ' + m + 'm');
    return t('ob.time.m', { m: Math.max(m, 1) }, Math.max(m, 1) + 'm');
  }

  const INVITE_FEATURE_LABELS = {
    desktop_view: ['ob.feat.desktop_view', 'View screen'],
    desktop_control: ['ob.feat.desktop_control', 'Control keyboard and mouse'],
    clipboard: ['ob.feat.clipboard', 'Clipboard'],
    files: ['ob.feat.files', 'Read and write files'],
    ssh: ['ob.feat.ssh', 'SSH shell'],
    exec: ['ob.feat.exec', 'Run commands'],
    network: ['ob.feat.network', 'Network services'],
  };

  function ensureGuestViewerRow() {
    let row = $('ov-guest-viewer-row') || (guestViewerEls ? guestViewerEls.row : null);
    const card = $('ov-invited-only');
    if (!row && card && typeof document.createElement === 'function') {
      row = document.createElement('div');
      row.id = 'ov-guest-viewer-row';
      row.className = 'row guest-viewer-row';
      row.hidden = true;

      const status = document.createElement('span');
      status.id = 'ov-guest-viewer-status';
      status.className = 'muted small';

      const btn = document.createElement('button');
      btn.type = 'button';
      btn.id = 'ov-guest-disconnect-btn';
      btn.className = 'sm danger';
      btn.hidden = true;

      row.append(status, btn);
      const actions = card.querySelector ? card.querySelector('.actions') : null;
      if (actions && typeof card.insertBefore === 'function') card.insertBefore(row, actions);
      else card.appendChild(row);
      guestViewerEls = { row, status, btn };
    } else if (row && !guestViewerEls) {
      guestViewerEls = {
        row,
        status: $('ov-guest-viewer-status'),
        btn: $('ov-guest-disconnect-btn'),
      };
    }
    const disconnectBtn = $('ov-guest-disconnect-btn') || (guestViewerEls ? guestViewerEls.btn : null);
    if (disconnectBtn && disconnectBtn.dataset && disconnectBtn.dataset.mhWired !== '1') {
      disconnectBtn.dataset.mhWired = '1';
      disconnectBtn.addEventListener('click', () => {
        if (modeNow() !== 'guest') return;
        void disconnectGuestViewers();
      });
    }
    return row;
  }

  function activeGuestGrantDescriptors() {
    const dv = get('deviceView');
    const st = get('status');
    const orgs = dv && dv.status && Array.isArray(dv.status.orgs) ? dv.status.orgs : [];
    const tempOrgs = orgs.filter((o) => o && o.temporary);
    const now = Date.now();
    const activeOnly = lastOverviewGrants.filter(
      ([, g]) =>
        g &&
        !g.revocation_pending &&
        (typeof g.access_until_ms !== 'number' || g.access_until_ms <= 0 || g.access_until_ms > now),
    );
    const grants = activeOnly.length
      ? activeOnly
      : lastOverviewGrants.filter(([, g]) => g);
    const out = [];
    for (const [grantAgentId, g] of grants) {
      const agentId = String(g.agent_id || grantAgentId || '').trim();
      const org = String(g.org || '').trim();
      let tenantId = String(g.tenant_id || '').trim();
      if (!tenantId && agentId) {
        const matchedOrg = tempOrgs.find((o) => o && o.agent_id === agentId && o.tenant_id);
        if (matchedOrg) tenantId = String(matchedOrg.tenant_id).trim();
      }
      if (!tenantId && tempOrgs.length === 1 && tempOrgs[0].tenant_id && grants.length === 1) {
        tenantId = String(tempOrgs[0].tenant_id).trim();
      }
      if (!tenantId && grants.length === 1 && st && st.personal_enrolled === false && st.tenant_id) {
        tenantId = String(st.tenant_id).trim();
      }
      out.push({ org, tenantId, agentId });
    }
    if (!out.length) {
      for (const o of tempOrgs) {
        const agentId = String(o.agent_id || '').trim();
        const tenantId = String(o.tenant_id || '').trim();
        const label = String(o.label || '').trim();
        const org = String(o.org || o.org_name || (label && label !== 'primary' ? label : '') || '').trim();
        if (org || tenantId || agentId) out.push({ org, tenantId, agentId });
      }
    }
    if (!out.length && modeNow() === 'guest' && st && st.personal_enrolled === false) {
      const agentId = String(st.agent_id || '').trim();
      const tenantId = String(st.tenant_id || '').trim();
      if (agentId || tenantId) out.push({ org: '', tenantId, agentId });
    }
    return out;
  }

  function matchSessionToDescriptor(s, d) {
    if (!s || !d) return 'none';
    const sOrg = String(s.org || '').trim();
    const sTenant = String(s.tenant_id || '').trim();
    const sAgent = String(s.agent_id || '').trim();
    if (
      (sAgent && d.agentId && sAgent !== d.agentId) ||
      (sTenant && d.tenantId && sTenant !== d.tenantId) ||
      (sOrg && d.org && sOrg !== d.org)
    ) {
      return 'conflict';
    }
    if (
      (sAgent && d.agentId && sAgent === d.agentId) ||
      (sTenant && d.tenantId && sTenant === d.tenantId) ||
      (sOrg && d.org && sOrg === d.org)
    ) {
      return 'match';
    }
    return 'none';
  }

  function resolveGuestViewerSessions() {
    const all = Array.isArray(guestSessions) ? guestSessions.filter((s) => s && s.session_id) : [];
    if (!all.length) return { visible: [], targets: [] };
    const grants = activeGuestGrantDescriptors();
    if (grants.length > 0) {
      const matched = all.filter((s) => grants.some((d) => matchSessionToDescriptor(s, d) === 'match'));
      if (matched.length > 0) {
        return {
          visible: matched,
          targets: matched.filter((s) => !s.reconnecting),
        };
      }
      const nonConflicting = all.filter((s) => {
        const sOrg = String(s.org || '').trim();
        const sTenant = String(s.tenant_id || '').trim();
        const sAgent = String(s.agent_id || '').trim();
        if (!sOrg && !sTenant && !sAgent) return true;
        return grants.some((d) => matchSessionToDescriptor(s, d) !== 'conflict');
      });
      if (!nonConflicting.length) return { visible: [], targets: [] };
      const single = nonConflicting.find((s) => !s.reconnecting) || nonConflicting[0];
      return {
        visible: [single],
        targets: single && !single.reconnecting ? [single] : [],
      };
    }
    // No grant metadata available yet: fall back to only the single displayed active session.
    const single = all.find((s) => !s.reconnecting) || all[0];
    return {
      visible: [single],
      targets: single && !single.reconnecting ? [single] : [],
    };
  }

  function paintGuestViewer() {
    const row = ensureGuestViewerRow();
    if (!row) return;
    if (modeNow() !== 'guest') {
      row.hidden = true;
      return;
    }
    const statusEl = $('ov-guest-viewer-status') || (guestViewerEls ? guestViewerEls.status : null);
    const btn = $('ov-guest-disconnect-btn') || (guestViewerEls ? guestViewerEls.btn : null);
    const { visible, targets } = resolveGuestViewerSessions();
    if (autoGuestNow() && visible.length === 0) {
      row.hidden = true;
      return;
    }
    row.hidden = false;
    if (visible.length > 0) {
      const first = visible[0];
      const who = (first && first.controller_name) || t('viewing.whoFallback', null, 'a remote operator');
      const extra = visible.length - 1;
      if (statusEl) {
        statusEl.className = 'small guest-viewer-active';
        statusEl.textContent =
          t('guest.viewerActive', { name: who }, who + ' is viewing your screen') +
          (extra > 0 ? ' +' + extra : '');
      }
      const hasDisconnectable = targets.length > 0;
      if (btn) {
        btn.hidden = !hasDisconnectable;
        btn.disabled = guestDisconnectBusy || !hasDisconnectable;
        btn.textContent = guestDisconnectBusy
          ? t('viewing.stopping', null, 'Stopping…')
          : t('guest.disconnectViewer', null, 'Disconnect Viewer');
      }
    } else {
      if (statusEl) {
        statusEl.className = 'muted small';
        statusEl.textContent = t('guest.noViewer', null, 'No one is viewing');
      }
      if (btn) {
        btn.hidden = true;
        btn.disabled = false;
      }
    }
  }

  async function disconnectGuestViewers() {
    if (guestDisconnectBusy || modeNow() !== 'guest') return;
    const { targets } = resolveGuestViewerSessions();
    if (!targets.length) return;
    const epoch = epochNow();
    guestDisconnectBusy = true;
    paintGuestViewer();
    try {
      for (const s of targets) {
        if (epoch !== epochNow() || modeNow() !== 'guest') return;
        await invoke('cmd_rc_disconnect', { session: s.session_id });
      }
    } catch (e) {
      if (epoch === epochNow() && modeNow() === 'guest') {
        pushOutput(formatErr(e, 'rc_disconnect'));
      }
    } finally {
      if (epoch === epochNow()) {
        guestDisconnectBusy = false;
        paintGuestViewer();
        if (modeNow() === 'guest') {
          void refreshGuestSessions();
        }
      }
    }
  }

  async function refreshGuestSessions() {
    if (modeNow() !== 'guest') {
      guestSessions = [];
      paintGuestViewer();
      return;
    }
    const seq = ++guestSessionsSeq;
    const epoch = epochNow();
    try {
      const next = await invoke('cmd_rc_sessions');
      if (seq !== guestSessionsSeq || epoch !== epochNow() || modeNow() !== 'guest') return;
      guestSessions = Array.isArray(next) ? next : [];
      paintGuestViewer();
      paintOverviewInvites({ fromPoll: true });
    } catch (_) {
      if (seq !== guestSessionsSeq || epoch !== epochNow()) return;
      guestSessions = [];
      paintGuestViewer();
    }
  }

  function paintOverviewInvites(opts) {
    const card = $('ov-invites-card');
    const list = $('ov-invites-list');
    const chip = $('ov-invites-chip');
    if (!card || !list) return;
    const mode = modeNow();
    if (mode !== 'guest' && mode !== 'signedIn') {
      hide(card);
      return;
    }
    if (
      opts &&
      opts.fromPoll &&
      ovLeavePendingId &&
      list.children &&
      list.children.length === lastOverviewGrants.length &&
      lastOverviewGrants.length > 0
    ) {
      return;
    }
    if (!lastOverviewGrants.length) {
      if (mode === 'guest' && !autoGuestNow()) {
        show(card);
        if (chip) chip.textContent = t('ov.invites.countChip', { n: 0 }, '0 active');
        list.replaceChildren();
        const empty = document.createElement('p');
        empty.className = 'muted small';
        empty.textContent = t('guest.empty', null, 'No active invitations');
        list.appendChild(empty);
      } else {
        hide(card);
      }
      return;
    }
    show(card);
    const activeCount = lastOverviewGrants.filter(([, g]) => g && g.access_until_ms > Date.now()).length;
    if (chip) {
      chip.textContent = t(
        'ov.invites.countChip',
        { n: activeCount },
        activeCount + ' active',
      );
    }
    const dv = get('deviceView');
    const restoreFocusKey = opts && opts.restoreFocusKey ? opts.restoreFocusKey : null;
    const focusConfirmCancelFor = opts && opts.focusConfirmCancelFor ? opts.focusConfirmCancelFor : null;
    list.replaceChildren();
    for (const [grantAgentId, g] of lastOverviewGrants) {
      const grantKey = g.invite_id || grantAgentId;
      const isLeaving = Boolean(grantKey && leavingGrantIds.has(grantKey));
      const row = document.createElement('div');
      row.className = 'inv-summary-row';
      row.dataset.grantKey = grantKey || '';
      const left = document.createElement('div');
      left.className = 'inv-summary-main';
      const who = document.createElement('strong');
      who.textContent = g.inviter && g.org
        ? g.inviter + ' (' + g.org + ')'
        : g.inviter || g.org || t('ob.held.fallbackTitle', null, 'Invitation');
      const meta = document.createElement('span');
      meta.className = 'muted small';
      const rem = fmtRemainingShort(g.access_until_ms);
      const expiryDate = g.access_until_ms ? fmtLocaleDateTime(g.access_until_ms) : '';
      const inviterPart = g.inviter
        ? t('guest.invitedBy', { name: g.inviter }, 'Invited by ' + g.inviter) + ' · '
        : '';
      meta.textContent =
        inviterPart +
        t('ov.invites.leftMeta', { left: rem }, rem + ' left') +
        (expiryDate ? ' · ' + t('guest.expiresAt', { date: expiryDate }, 'Expires ' + expiryDate) : '');
      left.append(who, meta);

      if (g.features && typeof g.features === 'object') {
        const chipsRow = document.createElement('div');
        chipsRow.className = 'inv-chips';
        const enabled = Object.keys(INVITE_FEATURE_LABELS).filter((k) => g.features[k] === true);
        if (enabled.length > 0) {
          for (const fname of enabled) {
            const [fkey, ffb] = INVITE_FEATURE_LABELS[fname];
            const fchip = document.createElement('span');
            fchip.className = 'chip ' + (fname === 'ssh' || fname === 'exec' || fname === 'network' ? 'chip-warn' : 'chip-muted');
            fchip.textContent = t(fkey, null, ffb);
            chipsRow.appendChild(fchip);
          }
          left.appendChild(chipsRow);
        }
      }

      const grantDesc = {
        org: String(g.org || '').trim(),
        tenantId: String(g.tenant_id || '').trim(),
        agentId: String(g.agent_id || grantAgentId || '').trim(),
      };
      const resolvedGuest = mode === 'guest' ? resolveGuestViewerSessions() : { visible: [] };
      const matchedSession =
        mode === 'guest' && resolvedGuest.visible.length > 0
          ? resolvedGuest.visible.find((s) => matchSessionToDescriptor(s, grantDesc) === 'match') ||
            (lastOverviewGrants.length === 1 &&
            matchSessionToDescriptor(resolvedGuest.visible[0], grantDesc) !== 'conflict'
              ? resolvedGuest.visible[0]
              : null)
          : null;
      const viewerName =
        (matchedSession && matchedSession.controller_name) ||
        g.active_viewer ||
        g.viewer_name ||
        (dv && dv.status && dv.status.active_viewer) ||
        '';
      if (viewerName) {
        const viewerNote = document.createElement('span');
        viewerNote.className = 'small guest-viewer-active';
        viewerNote.textContent = t(
          'guest.viewerActive',
          { name: String(viewerName) },
          String(viewerName) + ' is viewing your screen',
        );
        left.appendChild(viewerNote);
      }

      const pill = document.createElement('span');
      const grantConnected = isGrantOrgConnected(grantAgentId, g, dv);
      const leftMs = g.access_until_ms - Date.now();
      const expiringSoon = leftMs > 0 && leftMs < 3600_000;
      if (!dv || !dv.available) {
        pill.className = 'chip chip-err';
        pill.textContent = t('ob.held.stateServiceOff', null, 'Service offline');
      } else if (g.revocation_pending) {
        pill.className = 'chip chip-warn';
        pill.textContent = t('ob.held.stateRevoking', null, 'Cleanup pending');
      } else if (leftMs <= 0) {
        pill.className = 'chip chip-muted';
        pill.textContent = t('ob.time.expired', null, 'Expired');
      } else if (grantConnected) {
        pill.className = expiringSoon ? 'chip chip-warn' : 'chip chip-ok';
        pill.textContent = expiringSoon
          ? t('ob.held.stateExpiring', null, 'Expiring soon')
          : t('ob.held.stateOnline', null, 'Online');
      } else {
        pill.className = 'chip chip-warn';
        pill.textContent = t('ob.held.stateConnecting', null, 'Connecting…');
      }
      row.append(left, pill);

      if (g.invite_id) {
        const actWrap = document.createElement('div');
        actWrap.className = 'inv-summary-actions';
        const isConfirming = ovLeavePendingId === g.invite_id;
        if (!isConfirming) {
          const leaveBtn = document.createElement('button');
          leaveBtn.type = 'button';
          leaveBtn.className = 'sm danger';
          leaveBtn.textContent = isLeaving
            ? t('ob.held.leaving', null, 'Leaving invitation…')
            : t('guest.leaveAction', null, 'Leave Invite');
          leaveBtn.disabled = isLeaving;
          leaveBtn.addEventListener('click', () => {
            if (leavingGrantIds.has(grantKey)) return;
            ovLeavePendingId = g.invite_id;
            paintOverviewInvites({ focusConfirmCancelFor: g.invite_id });
          });
          actWrap.appendChild(leaveBtn);
          if (restoreFocusKey && restoreFocusKey === grantKey && typeof leaveBtn.focus === 'function') {
            leaveBtn.focus();
          }
        } else {
          const warn = document.createElement('span');
          warn.className = 'muted small';
          warn.textContent = t(
            'guest.leaveConfirm',
            null,
            'Access through this invitation ends on this device immediately.',
          );
          const noBtn = document.createElement('button');
          noBtn.type = 'button';
          noBtn.className = 'sm';
          noBtn.textContent = t('common.cancel', null, 'Cancel');
          noBtn.disabled = isLeaving;
          const yesBtn = document.createElement('button');
          yesBtn.type = 'button';
          yesBtn.className = 'sm danger';
          yesBtn.textContent = isLeaving
            ? t('ob.held.leaving', null, 'Leaving invitation…')
            : t('ob.held.leaveConfirmBtn', null, 'Confirm leave');
          yesBtn.disabled = isLeaving;
          noBtn.addEventListener('click', () => {
            if (leavingGrantIds.has(grantKey)) return;
            ovLeavePendingId = null;
            paintOverviewInvites({ restoreFocusKey: grantKey });
          });
          yesBtn.addEventListener('click', async () => {
            if (leavingGrantIds.has(grantKey)) return;
            const epoch = epochNow();
            leavingGrantIds.add(grantKey);
            yesBtn.disabled = true;
            noBtn.disabled = true;
            yesBtn.textContent = t('ob.held.leaving', null, 'Leaving invitation…');
            try {
              const res = await invoke('cmd_leave', { inviteId: g.invite_id });
              if (epoch !== epochNow()) return;
              leavingGrantIds.delete(grantKey);
              ovLeavePendingId = null;
              if (
                res &&
                typeof res === 'object' &&
                res.snapshot &&
                typeof res.snapshot === 'object' &&
                typeof res.snapshot.revision === 'number' &&
                window.MeshHarbor.applyAuthSnapshot
              ) {
                window.MeshHarbor.applyAuthSnapshot(res.snapshot);
              } else if (window.MeshHarbor.refreshAccountState) {
                await window.MeshHarbor.refreshAccountState();
              }
              if (window.MeshHarbor.refreshStatus) void window.MeshHarbor.refreshStatus();
              void refreshOverviewInvites();
            } catch (e) {
              if (epoch !== epochNow()) return;
              leavingGrantIds.delete(grantKey);
              paintOverviewInvites();
              pushOutput(formatErr(e, 'leave_invite'));
            }
          });
          actWrap.append(warn, noBtn, yesBtn);
          if (focusConfirmCancelFor === g.invite_id && typeof noBtn.focus === 'function') {
            noBtn.focus();
          }
        }
        row.appendChild(actWrap);
      }

      list.appendChild(row);
    }
  }

  async function refreshOverviewInvites() {
    const card = $('ov-invites-card');
    if (!card) return;
    if (currentView && currentView() !== 'overview') return;
    const mode = modeNow();
    const s = get('status');
    if (mode === 'booting' || mode === 'idle' || mode === 'reauthRequired') {
      lastOverviewGrants = [];
      hide(card);
      return;
    }
    if (mode === 'signedIn' && s && !s.has_invitations) {
      lastOverviewGrants = [];
      hide(card);
      return;
    }
    const seq = ++ovInvSeq;
    const epoch = epochNow();
    try {
      const held = await invoke('cmd_invitations');
      if (seq !== ovInvSeq || epoch !== epochNow()) return;
      const nowMode = modeNow();
      if (nowMode !== 'guest' && nowMode !== 'signedIn') return;
      lastOverviewGrants = held && Array.isArray(held.grants) ? held.grants : [];
      paintOverviewInvites();
      if (modeNow() === 'guest') paintGuestViewer();
    } catch (_) {
      if (seq !== ovInvSeq || epoch !== epochNow()) return;
    }
  }

  function paintDeviceView(dv) {
    if (!dv) return;
    const mode = modeNow();
    if (mode === 'booting' || mode === 'idle' || mode === 'reauthRequired') {
      setText('ov-link', t('ov.device.linkNotSignedIn', null, 'Not signed in'));
      setText('ov-daemon-version', fmtVer(dv.available && dv.status ? dv.status.version : null));
      setText('ov-name', '—');
      setText('ov-ip', '—');
      paintExit(null);
      paintDns(null);
      paintCounts(dv);
      return;
    }
    const invitedOnly = mode === 'guest';
    const autoGuest = invitedOnly && autoGuestNow();
    if (invitedOnly) {
      paintGuestCardChrome(autoGuest, dv);
    }
    if (!dv.available) {
      setText('ov-link', t('ov.device.linkOffline', null, 'Service offline'));
      setText('ov-daemon-version', '—');
      setText('ov-ip', '—');
      if (invitedOnly && !autoGuest) {
        setText('ov-guest-status-chip', t('guest.offline', null, 'Invitation offline'));
      }
      paintExit(null);
      paintDns(null);
      paintCounts(dv);
      if (invitedOnly) paintGuestViewer();
      paintOverviewInvites({ fromPoll: true });
      return;
    }
    const st = dv.status || {};
    const curStatus = get ? get('status') : null;
    setText('ov-name', st.name || (curStatus && curStatus.device_name) || '—');
    setText('ov-daemon-version', fmtVer(st.version));
    const tempOrgOnline =
      Array.isArray(st.orgs) && st.orgs.some((o) => o && o.temporary && o.connected);
    if (invitedOnly) {
      const guestOnline = tempOrgOnline || st.connected;
      if (!autoGuest) {
        setText(
          'ov-guest-status-chip',
          guestOnline
            ? t('guest.connected', null, 'Guest connected')
            : t('guest.connecting', null, 'Connecting to invitation…'),
        );
      }
      setText(
        'ov-link',
        autoGuest
          ? guestOnline
            ? t('guest.modeChip', null, 'Guest')
            : t('ov.device.linkDisconnected', null, 'Disconnected')
          : guestOnline
            ? t('ov.device.linkInviteActive', null, 'Guest connected')
            : t('ov.device.linkDisconnected', null, 'Disconnected'),
      );
      setText('ov-ip', '—');
      paintExit(null);
      paintDns(null);
      paintCounts(dv);
      paintGuestViewer();
      paintOverviewInvites({ fromPoll: true });
      if (!currentView || currentView() === 'overview') void refreshGuestSessions();
      const openWebActions = $('ov-open-web-actions');
      const openWebBtn = $('ov-btn-open-web');
      if (openWebActions) openWebActions.hidden = true;
      if (openWebBtn) openWebBtn.hidden = true;
      return;
    }
    setText(
      'ov-link',
      st.connected
        ? t('ov.device.linkConnected', null, 'Connected')
        : tempOrgOnline
          ? t('ov.device.linkInviteOnlyOnline', null, 'Guest connected')
          : t('ov.device.linkDisconnected', null, 'Disconnected'),
    );
    setText(
      'ov-ip',
      st.overlay_ip
        ? st.overlay_ip6
          ? st.overlay_ip + ' · ' + st.overlay_ip6
          : st.overlay_ip
        : t('ov.device.noOverlayIp', null, '(no overlay IP)'),
    );
    paintExit(st.exit_node);
    paintDns(st.dns);
    paintCounts(dv);
    paintOverviewInvites({ fromPoll: true });
  }

  // S2 — MagicDNS status: hidden unless the overlay publishes a magic
  // domain; the two failure states (resolver down / OS steer failed) are
  // spelled out so name-resolution complaints never need log spelunking.
  function paintDns(dns) {
    const label = $('ov-dns-label');
    const dd = $('ov-dns');
    if (!label || !dd) return;
    if (!dns) {
      label.hidden = true;
      dd.hidden = true;
      return;
    }
    label.hidden = false;
    dd.hidden = false;
    // FR-97 P3h — a steer the host's own resolver never asks is not active.
    const health = !dns.resolver_bound
      ? t('ov.device.dnsResolverDown', null, 'resolver DOWN')
      : !dns.os_steer_active
        ? t('ov.device.dnsSteerFailed', null, 'OS steer failed')
        : dns.os_steer_bypassed
          ? t('ov.device.dnsBypassed', { why: dns.os_steer_bypassed }, 'steered but bypassed: ' + dns.os_steer_bypassed)
          : t('ov.device.dnsActive', null, 'active');
    dd.textContent =
      dns.magic_domain +
      ' · ' +
      health +
      (dns.answer_aaaa ? '' : t('ov.device.dnsAaaaOff', null, ' · AAAA off'));
  }

  function paintCounts(dv) {
    const label = $('ov-counts-label');
    const dd = $('ov-counts');
    if (!signedInNow()) {
      if (label) label.hidden = true;
      if (dd) dd.hidden = true;
      setText('ov-counts', '—');
      return;
    }
    if (label) label.hidden = false;
    if (dd) dd.hidden = false;
    const tempOrgs = new Set(
      ((dv && dv.status && dv.status.orgs) || [])
        .filter((o) => o.temporary)
        .map((o) => o.label),
    );
    const peers = ((dv && dv.peers) || []).filter((p) => !p.org || !tempOrgs.has(p.org));
    // Include this device (`self`) once so Overview matches the Devices page
    // total (which includes self) instead of showing 1 fewer device.
    const hasSelf = Boolean(dv && dv.available && dv.status);
    const selfOnline = Boolean(hasSelf && dv.status.connected);
    const total = peers.length + (hasSelf ? 1 : 0);
    const online = peers.filter((p) => p.online).length + (selfOnline ? 1 : 0);
    let text = t(
      'ov.device.counts',
      { online, total },
      online + ' of ' + total + ' devices online',
    );
    if (routesActive !== null) {
      text += t(
        'ov.device.countsRoutes',
        { routes: routesActive },
        ' · ' + routesActive + ' routes active',
      );
    }
    setText('ov-counts', total ? text : '—');
  }

  // P5 exit-node status: only rendered when this node is configured as an
  // exit-node client; the withheld_reason / v6 / DNS caveats surface the
  // fail-closed states so a "why is my traffic not moving" never needs logs.
  function paintExit(exit) {
    const card = $('ov-exit-card');
    if (!exit) { hide(card); return; }
    show(card);
    setText('ov-exit-selector', exit.selector || '—');
    const chip = $('ov-exit-chip');
    if (chip) {
      chip.textContent = exit.active
        ? t('ov.exit.active', null, 'Active')
        : t('ov.exit.withheld', null, 'Withheld');
      chip.className = 'chip ' + (exit.active ? 'chip-ok' : 'chip-warn');
    }
    let detail;
    if (exit.active && exit.socks5_port) {
      // FR-97 P0c-3 — a netstack node installs no OS routes: only what its
      // SOCKS5 front dials rides the exit, so the v6/DNS caveats below (which
      // describe a host whose traffic all goes through it) would mislead.
      detail = t(
        'ov.exit.socksOnly',
        { port: exit.socks5_port },
        'only SOCKS5 clients of 127.0.0.1:' +
          exit.socks5_port +
          ' use the exit (IPv4 destinations) · nothing else on this device does',
      );
    } else if (exit.active) {
      const caveats = [];
      if (!exit.v6_active) caveats.push(t('ov.exit.v6Blackholed', null, 'IPv6 blackholed (exit is v4-only)'));
      if (!exit.dns_steered) caveats.push(t('ov.exit.dnsNotSteered', null, 'DNS not steered — queries may leak locally'));
      detail = caveats.length
        ? t('ov.exit.routingCaveats', { caveats: caveats.join(' · ') }, 'routing active · ' + caveats.join(' · '))
        : t('ov.exit.routingAll', null, 'all traffic routes via the exit node');
    } else {
      detail = exit.withheld_reason || t('ov.exit.notActive', null, 'not active');
    }
    setText('ov-exit-status', detail);
  }

  function pushOutput(text) {
    const el = $('action-output');
    if (!el) return;
    if (!text) {
      hide(el);
      return;
    }
    el.textContent = text;
    show(el);
  }

  /* ── Self-update UI state machine (LocalAPI daemon-driven) ──────── */
  const ACTIVE_UPDATE_STAGES = new Set([
    'checking',
    'downloading',
    'verifying',
    'installing',
    'queued',
    'restarting',
  ]);

  function stripAgentTag(v) {
    if (!v) return '';
    return String(v).replace(/^agent-v/, '');
  }

  function fmtBytes(n) {
    if (typeof n !== 'number' || !Number.isFinite(n) || n < 0) return '0 B';
    if (n < 1024) return n + ' B';
    if (n < 1024 * 1024) return (n / 1024).toFixed(1) + ' KB';
    return (n / (1024 * 1024)).toFixed(1) + ' MB';
  }

  function describeUpdate(info, translate) {
    const tr = translate || t;
    const s = info || { stage: 'idle', current: '' };
    const stage = String(s.stage || 'idle');
    const current = formatUpdateVersion(s.current);
    const latest = formatUpdateVersion(s.latest);
    const done = typeof s.downloaded_bytes === 'number' ? s.downloaded_bytes : null;
    const total = typeof s.total_bytes === 'number' && s.total_bytes > 0 ? s.total_bytes : null;
    const pct = done !== null && total !== null
      ? Math.max(0, Math.min(100, Math.round((done * 100) / total)))
      : null;

    let text = '';
    let tone = '';
    let detail = s.message || '';
    let showProgress = false;
    let indeterminate = false;
    let showInstall = false;
    let installLabelKey = 'ov.updates.install';
    let showBanner = false;
    let bannerTitle = '';
    let bannerSub = '';

    if (stage === 'checking') {
      text = tr('ov.updates.checking', null, 'Checking for updates…');
      showProgress = true;
      indeterminate = true;
    } else if (stage === 'up_to_date') {
      text = tr('ov.updates.upToDate', { version: current || latest }, 'Up to date (' + (current || latest) + ').');
      tone = 'ok';
    } else if (stage === 'available' || stage === 'ready') {
      const staged = Boolean(s.staged_ready || stage === 'ready');
      text = staged
        ? tr('ov.updates.readyBannerTitle', { latest }, 'Version ' + latest + ' is ready to install')
        : tr('ov.updates.available', { current, latest }, 'Update available: ' + current + ' → ' + latest + '.');
      showInstall = true;
      installLabelKey = staged ? 'ov.updates.installNow' : 'ov.updates.install';
      showBanner = Boolean(latest);
      bannerTitle = staged
        ? tr('ov.updates.readyBannerTitle', { latest }, 'Version ' + latest + ' is ready to install')
        : tr('ov.updates.availableBannerTitle', { latest }, 'Version ' + latest + ' is available');
      if (staged) {
        if (s.defer_reason === 'active_session' || s.defer_reason === 'active_work') {
          bannerSub = tr(
            'ov.updates.readyWaitingSession',
            null,
            'Pre-downloaded and verified. Waiting for active sessions to finish, or click Install now.',
          );
        } else if (s.defer_reason === 'user_active') {
          bannerSub = tr(
            'ov.updates.readyWaitingIdle',
            null,
            'Pre-downloaded and verified. Will install automatically once idle or locked, or click Install now.',
          );
        } else {
          bannerSub = tr(
            'ov.updates.readyImmediate',
            null,
            'Pre-downloaded and signature-verified — installs without waiting to download.',
          );
        }
      } else {
        bannerSub = tr('ov.updates.available', { current, latest }, 'Update available: ' + current + ' → ' + latest + '.');
      }
    } else if (stage === 'downloading') {
      text = pct !== null
        ? tr(
            'ov.updates.downloadingProgress',
            { latest, done: fmtBytes(done), total: fmtBytes(total), pct: String(pct) },
            'Downloading ' + latest + '… ' + fmtBytes(done) + ' / ' + fmtBytes(total) + ' (' + pct + '%)',
          )
        : tr('ov.updates.downloading', { latest }, 'Downloading ' + latest + '…');
      showProgress = true;
      indeterminate = pct === null;
    } else if (stage === 'verifying') {
      text = tr('ov.updates.verifying', { latest }, 'Verifying signature for ' + latest + '…');
      showProgress = true;
      indeterminate = true;
    } else if (stage === 'installing') {
      text = tr('ov.updates.installing', { latest: latest || current }, 'Installing ' + (latest || current) + '…');
      showProgress = true;
      indeterminate = true;
    } else if (stage === 'queued') {
      text = tr('ov.updates.queued', null, 'Queued for the system update helper…');
      showProgress = true;
      indeterminate = true;
    } else if (stage === 'restarting') {
      text = tr('ov.updates.restarting', { latest: latest || current }, 'Restarting device service onto ' + (latest || current) + '…');
      showProgress = true;
      indeterminate = true;
    } else if (stage === 'succeeded') {
      text = tr('ov.updates.succeeded', { version: latest || current }, 'Updated to ' + (latest || current) + '.');
      tone = 'ok';
    } else if (stage === 'disabled') {
      text = tr('ov.updates.disabled', null, 'Automatic updates are disabled on this device.');
    } else if (stage === 'failed') {
      const reason = s.message || 'unknown error';
      text = tr('ov.updates.failed', { reason }, 'Update failed: ' + reason);
      tone = 'error';
      showInstall = Boolean(s.update_available || latest);
      installLabelKey = 'ov.updates.retry';
      detail = '';
    }

    return {
      stage,
      active: ACTIVE_UPDATE_STAGES.has(stage),
      text,
      tone,
      detail,
      showProgress,
      indeterminate,
      pct,
      progressLabel: pct !== null ? pct + '%' : '',
      showInstall,
      installLabelKey,
      showBanner,
      bannerTitle,
      bannerSub,
    };
  }

  let lastUpdateInfo = null;
  let updatePollTimer = null;
  let updateRestartTarget = null;
  let updateRestartStartedAt = 0;

  function stopUpdatePoll() {
    if (updatePollTimer) {
      clearTimeout(updatePollTimer);
      updatePollTimer = null;
    }
  }

  function paintUpdate(info) {
    lastUpdateInfo = info || null;
    const view = describeUpdate(info);
    const statusEl = $('ov-update-status');
    const progWrap = $('ov-update-progress');
    const bar = progWrap ? progWrap.querySelector('.upd-bar') : null;
    const fill = $('ov-update-bar-fill');
    const progText = $('ov-update-progress-text');
    const btnCheck = $('btn-check-update');
    const btnApply = $('btn-apply-update');
    const banner = $('ov-update-ready-banner');
    const bannerTitle = $('ov-update-banner-title');
    const bannerSub = $('ov-update-banner-sub');
    const bannerBtn = $('ov-update-banner-btn');

    if (statusEl) {
      if (view.text) {
        statusEl.textContent = view.text;
        statusEl.className = 'small ' + (view.tone === 'error' ? 'is-error' : view.tone === 'ok' ? 'is-ok' : 'muted');
        show(statusEl);
      } else {
        hide(statusEl);
      }
    }

    if (progWrap && bar && fill) {
      if (view.showProgress) {
        show(progWrap);
        bar.classList.toggle('is-indeterminate', view.indeterminate);
        if (view.indeterminate) {
          fill.style.width = '';
          bar.removeAttribute('aria-valuenow');
        } else {
          const pct = view.pct === null ? 0 : view.pct;
          fill.style.width = pct + '%';
          bar.setAttribute('aria-valuenow', String(pct));
        }
        if (progText) progText.textContent = view.progressLabel;
      } else {
        hide(progWrap);
      }
    }

    if (btnCheck) btnCheck.disabled = view.active;
    if (btnApply) {
      btnApply.disabled = view.active;
      btnApply.textContent = t(view.installLabelKey, null, 'Install update');
      if (view.showInstall && !view.active) show(btnApply);
      else hide(btnApply);
    }

    if (banner) {
      if (view.showBanner && !view.active) {
        if (bannerTitle) bannerTitle.textContent = view.bannerTitle;
        if (bannerSub) bannerSub.textContent = view.bannerSub;
        if (bannerBtn) {
          bannerBtn.disabled = false;
          bannerBtn.textContent = t(view.installLabelKey, null, 'Install now');
        }
        show(banner);
      } else {
        hide(banner);
      }
    }

    pushOutput(view.detail);
  }

  function scheduleUpdatePoll(delayMs) {
    stopUpdatePoll();
    updatePollTimer = setTimeout(() => {
      updatePollTimer = null;
      void pollUpdateStatus();
    }, delayMs);
  }

  async function pollUpdateStatus() {
    const seq = ++updateSeq;
    const epoch = epochNow();
    try {
      const info = await invoke('cmd_update_status');
      if (seq !== updateSeq || epoch !== epochNow()) return;
      if (updateRestartTarget) {
        const cur = stripAgentTag(info && info.current);
        const target = stripAgentTag(updateRestartTarget);
        if (cur && target && cur === target) {
          updateRestartTarget = null;
          paintUpdate({
            current: cur,
            latest: target,
            stage: 'succeeded',
            update_available: false,
          });
          return;
        }
        if (
          info &&
          (info.stage === 'idle' || info.stage === 'up_to_date') &&
          Date.now() - updateRestartStartedAt < 180000
        ) {
          paintUpdate({
            current: info.current,
            latest: updateRestartTarget,
            stage: 'restarting',
            update_available: true,
          });
          scheduleUpdatePoll(1500);
          return;
        }
        if (info && info.stage === 'failed') {
          updateRestartTarget = null;
        }
      }
      paintUpdate(info);
      if (info && ACTIVE_UPDATE_STAGES.has(info.stage)) {
        if (info.stage === 'restarting' || info.stage === 'queued') {
          updateRestartTarget = info.latest || updateRestartTarget;
          if (!updateRestartStartedAt) updateRestartStartedAt = Date.now();
        }
        scheduleUpdatePoll(1000);
      }
    } catch (_e) {
      if (seq !== updateSeq || epoch !== epochNow()) return;
      // Service is expected to go unreachable briefly while restarting onto
      // the new binary; show a calm "restarting" state instead of a scary error.
      if (updateRestartTarget && Date.now() - updateRestartStartedAt < 180000) {
        paintUpdate({
          current: lastUpdateInfo ? lastUpdateInfo.current : '',
          latest: updateRestartTarget,
          stage: 'restarting',
          update_available: true,
        });
        scheduleUpdatePoll(1500);
      }
    }
  }

  async function triggerCheckUpdate() {
    const seq = ++updateSeq;
    const epoch = epochNow();
    paintUpdate({
      current: lastUpdateInfo ? lastUpdateInfo.current : '',
      stage: 'checking',
    });
    try {
      const info = await invoke('cmd_check_update');
      if (seq !== updateSeq || epoch !== epochNow()) return;
      paintUpdate(info);
      if (info && ACTIVE_UPDATE_STAGES.has(info.stage)) {
        scheduleUpdatePoll(1000);
      }
    } catch (e) {
      if (seq !== updateSeq || epoch !== epochNow()) return;
      paintUpdate({
        current: lastUpdateInfo ? lastUpdateInfo.current : '',
        stage: 'failed',
        message: formatErr(e, 'update_check'),
      });
    }
  }

  async function triggerApplyUpdate() {
    const seq = ++updateSeq;
    const epoch = epochNow();
    const knownLatest = lastUpdateInfo ? lastUpdateInfo.latest : null;
    updateRestartTarget = knownLatest;
    updateRestartStartedAt = Date.now();
    paintUpdate({
      current: lastUpdateInfo ? lastUpdateInfo.current : '',
      latest: knownLatest,
      stage: 'installing',
      update_available: true,
    });
    try {
      const info = await invoke('cmd_apply_update');
      if (seq !== updateSeq || epoch !== epochNow()) return;
      if (info && info.latest) updateRestartTarget = info.latest;
      paintUpdate(info);
      if (info && ACTIVE_UPDATE_STAGES.has(info.stage)) {
        scheduleUpdatePoll(1000);
      } else if (info && info.stage === 'failed') {
        updateRestartTarget = null;
      }
    } catch (e) {
      if (seq !== updateSeq || epoch !== epochNow()) return;
      updateRestartTarget = null;
      paintUpdate({
        current: lastUpdateInfo ? lastUpdateInfo.current : '',
        latest: knownLatest,
        stage: 'failed',
        update_available: Boolean(knownLatest),
        message: formatErr(e, 'update_apply'),
      });
    }
  }

  window.MeshHarborOverview = {
    describeUpdate,
    fmtBytes,
    stripAgentTag,
    formatUpdateVersion,
  };

  /* ── FR-84 D4: what this device can encode ─────────────────────────
   *
   * `cmd_encoder_caps` reads the service's CACHED probe; the service probes
   * at its first server connection, never because this card asked. Before
   * that the answer is `not_probed`, and only then does the card poll (5 s),
   * stopping as soon as the answer can no longer change by itself. It is
   * re-read when the service comes back or changes (version / node).
   */

  const CODEC_ROWS = [
    ['h264', 'H.264'],
    ['hevc', 'HEVC'],
    ['vp9', 'VP9'],
    ['av1', 'AV1'],
  ];
  const BACKEND_ORDER = [
    'nvenc', 'qsv', 'amf', 'vaapi', 'd3d12', 'vulkan', 'videotoolbox', 'mf', 'openh264', 'libvpx',
  ];
  const BACKEND_LABEL = {
    nvenc: 'NVENC',
    qsv: 'Quick Sync',
    amf: 'AMF',
    vaapi: 'VA-API',
    d3d12: 'D3D12',
    vulkan: 'Vulkan',
    videotoolbox: 'VideoToolbox',
    mf: 'Media Foundation',
    openh264: 'OpenH264',
    libvpx: 'libvpx',
  };
  const CHROMA_LABEL = { yuv420: '4:2:0', yuv444: '4:4:4' };
  const ENC_POLL_MS = 5000;

  let encTimer = null;
  let encInflight = false;
  let encLast = null;
  let lastDaemonKey = null;

  // The answer can still change by itself only before the first probe.
  function encPending(view) {
    return !!(view && view.available && view.caps && view.caps.state === 'not_probed');
  }

  function stopEncPoll() {
    if (encTimer !== null) {
      clearTimeout(encTimer);
      encTimer = null;
    }
  }

  async function refreshEncoderCaps() {
    if (modeNow() !== 'signedIn') {
      stopEncPoll();
      return;
    }
    if (encInflight) return;
    encInflight = true;
    stopEncPoll();
    const seq = ++encSeq;
    const epoch = epochNow();
    let view;
    try {
      view = await invoke('cmd_encoder_caps');
    } catch (e) {
      view = { available: false, reason: 'gui_error', error: e };
    } finally {
      encInflight = false;
    }
    if (seq !== encSeq || epoch !== epochNow() || modeNow() !== 'signedIn') return;
    encLast = view;
    paintEncoderCaps(view);
    // Poll only while nothing has been probed AND someone is looking; the
    // tray-resident window keeps its timers running when hidden, and a
    // service that cannot reach its server can stay unprobed for days.
    if (encPending(view)) {
      encTimer = setTimeout(() => {
        encTimer = null;
        if (currentView() === 'overview' && !document.hidden && modeNow() === 'signedIn') {
          void refreshEncoderCaps();
        }
      }, ENC_POLL_MS);
    }
  }

  function encChip(text, cls) {
    const chip = $('ov-enc-chip');
    if (!chip) return;
    chip.textContent = text;
    chip.className = 'chip ' + cls;
  }

  function encNote(text) {
    const note = $('ov-enc-note');
    if (!note) return;
    note.textContent = text || '';
    note.hidden = !text;
  }

  function paintEncoderCaps(view) {
    if (!view || modeNow() !== 'signedIn') return;
    const matrix = $('ov-enc-matrix');
    const foot = $('ov-enc-foot');
    const deniedLine = $('ov-enc-denied');
    const raw = $('ov-enc-raw');
    hide(matrix);
    hide(foot);
    hide(deniedLine);
    hide(raw);

    if (!view.available) {
      if (view.reason === 'old_daemon') {
        encChip(t('ov.enc.chipUnavailable', null, 'Unavailable'), 'chip-muted');
        encNote(t('ov.enc.noteOldDaemon', null, 'Update MeshHarbor to view video encoding details.'));
      } else if (view.reason === 'daemon_unreachable') {
        encChip(t('ov.enc.chipOffline', null, 'Offline'), 'chip-muted');
        encNote(t('ov.enc.noteOffline', null, 'The device service is not running.'));
      } else {
        encChip(t('ov.enc.chipUnavailable', null, 'Unavailable'), 'chip-muted');
        const msg = view.error
          ? formatErr(view.error, 'encoder_caps')
          : view.reason && view.reason !== 'gui_error'
            ? formatErr(view.reason, 'encoder_caps')
            : t('ov.enc.unavailable', null, 'Video encoding information is unavailable.');
        encNote(msg);
      }
      return;
    }
    const caps = view.caps || {};
    if (caps.state === 'unsupported') {
      encChip(t('ov.enc.chipNone', null, 'None'), 'chip-muted');
      encNote(t('ov.enc.noteUnsupported', null, 'This build of the device service has no video encoders (signaling only).'));
      return;
    }
    if (caps.state === 'not_probed') {
      encChip(t('ov.enc.chipNotProbed', null, 'Not checked yet'), 'chip-muted');
      encNote(
        t('ov.enc.checking', null, 'Checking video encoding…'),
      );
      return;
    }
    if (caps.state !== 'ready') {
      encChip(t('ov.enc.chipUnknown', null, 'Unknown'), 'chip-muted');
      encNote(
        t(
          'ov.enc.noteUnknown',
          { state: caps.state },
          'Video encoding reported an unrecognized state (' + caps.state + ').',
        ),
      );
      return;
    }

    const cells = caps.cells || [];
    const hwCount = cells.filter((c) => c.hardware).length;
    encChip(
      hwCount
        ? t('ov.enc.chipHardware', null, 'Hardware')
        : cells.length
          ? t('ov.enc.software', null, 'Software encoding')
          : t('ov.enc.chipNoEncoder', null, 'No encoder'),
      hwCount ? 'chip-ok' : 'chip-warn',
    );
    encNote(
      cells.length
        ? ''
        : t('ov.enc.noteNoEncoder', null, 'No encoder is available on this device — remote sessions cannot stream video.'),
    );
    if (cells.length) paintMatrix(cells, view.denied_cells || []);
    paintEncFooter(caps);
  }

  function paintMatrix(cells, deniedCells) {
    // Columns: the backends the probe opened something on, in a fixed order
    // (unknown future backends last, alphabetically).
    const present = new Set(cells.map((c) => c.backend));
    const backends = BACKEND_ORDER.filter((b) => present.has(b)).concat(
      [...present].filter((b) => !BACKEND_ORDER.includes(b)).sort(),
    );
    const head = $('ov-enc-head');
    head.textContent = '';
    const corner = document.createElement('th');
    corner.textContent = t('ov.enc.codecCol', null, 'Codec');
    head.appendChild(corner);
    for (const b of backends) {
      const th = document.createElement('th');
      th.textContent = BACKEND_LABEL[b] || b;
      head.appendChild(th);
    }

    const rows = $('ov-enc-rows');
    rows.textContent = '';
    for (const [codec, label] of CODEC_ROWS) {
      const tr = document.createElement('tr');
      const name = document.createElement('td');
      name.textContent = label;
      tr.appendChild(name);
      for (const b of backends) {
        const td = document.createElement('td');
        const cell = cells.find((c) => c.codec === codec && c.backend === b);
        const opened = new Set((cell && cell.chroma) || []);
        for (const chroma of (cell && cell.chroma) || []) {
          const span = document.createElement('span');
          span.className = 'enc-cell ' + (cell.hardware ? 'enc-hw' : 'enc-sw');
          span.textContent = CHROMA_LABEL[chroma] || chroma;
          const backend = BACKEND_LABEL[b] || b;
          span.title = cell.hardware
            ? t('ov.enc.cellTipHw', { codec, backend }, 'Hardware ' + codec + ' on ' + backend)
            : t('ov.enc.cellTipSw', { codec, backend }, 'Software ' + codec + ' on ' + backend);
          td.appendChild(span);
        }
        // A denied cell is never opened, so it is not in `cells`: struck
        // through where the probe would otherwise have tried it.
        for (const d of deniedCells) {
          if (d.codec !== codec || d.backend !== b || opened.has(d.chroma)) continue;
          const span = document.createElement('span');
          span.className = 'enc-cell enc-denied';
          span.textContent = CHROMA_LABEL[d.chroma] || d.chroma;
          span.title = t(
            'ov.enc.cellTipDenied',
            { entry: d.entry },
            'Denied by encoder_cells_deny (' + d.entry + ') — never opened',
          );
          td.appendChild(span);
        }
        if (!td.childNodes.length) {
          td.textContent = '—';
          td.className = 'muted';
        }
        tr.appendChild(td);
      }
      rows.appendChild(tr);
    }
    show($('ov-enc-matrix'));
  }

  function paintEncFooter(caps) {
    const parts = [];
    if (caps.probe_ms != null) {
      parts.push(t('ov.enc.probedIn', { ms: caps.probe_ms }, 'probed in ' + caps.probe_ms + ' ms'));
    }
    parts.push(
      caps.probe_cached
        ? t('ov.enc.probeCached', null, 'from the probe cache')
        : t('ov.enc.probeFresh', null, 'fresh probe'),
    );
    if (caps.encoder_preference) {
      parts.push(
        t('ov.enc.preference', { pref: caps.encoder_preference }, 'preference: ' + caps.encoder_preference),
      );
    }
    const foot = $('ov-enc-foot');
    foot.textContent = parts.join(' · ');
    show(foot);

    const denied = caps.denied || [];
    const deniedLine = $('ov-enc-denied');
    if (deniedLine) {
      if (denied.length) {
        deniedLine.textContent = t('ov.enc.deniedList', { list: denied.join(', ') }, 'Disabled encoders: ' + denied.join(', '));
        show(deniedLine);
      } else {
        hide(deniedLine);
      }
    }

    setText('ov-enc-hw', (caps.hw_encoders || []).join(', ') || '—');
    setText('ov-enc-codecs', (caps.codecs || []).join(', ') || '—');
    show($('ov-enc-raw'));
  }

  // Re-read both D4 cards when the service appears, disappears, or is a
  // different process (an update changes the version, a re-enroll the node);
  // between those, keep the drop folder current from the 2 s poll.
  function watchDaemon(dv) {
    if (modeNow() !== 'signedIn') {
      stopEncPoll();
      return;
    }
    const st = (dv && dv.available && dv.status) || null;
    const key = st ? (st.version || '') + '|' + (st.node_id || '') : 'offline';
    if (key !== lastDaemonKey) {
      lastDaemonKey = key;
      void refreshEncoderCaps();
      void refreshFilesDir();
      return;
    }
    if (st && filesView && filesView.available && st.files_dir && st.files_dir !== filesView.effective) {
      filesView.effective = st.files_dir;
      paintFilesDir();
    }
  }

  /* ── FR-84 D4: where dropped files land ─────────────────────────────
   *
   * `cmd_files_dir_view` = the service's effective folder + the configured
   * value, read on entry and after a change; the 2 s device-view poll keeps
   * the effective folder current in between. Every change goes through the
   * service (it knows whom it writes as); its refusals show verbatim.
   */

  let filesView = null;
  let filesBusy = false;

  // Windows paths compare case- and separator-insensitively; POSIX ones
  // exactly (a trailing separator aside).
  function samePath(a, b) {
    if (!a || !b) return false;
    const windows = /^[A-Za-z]:|^\\\\/.test(a);
    const norm = (s) => {
      const tStr = s.replace(/[\\/]+$/, '');
      return windows ? tStr.replace(/\//g, '\\').toLowerCase() : tStr;
    };
    return norm(a) === norm(b);
  }

  function filesMsg(text, isError) {
    const el = $('ov-files-msg');
    if (!el) return;
    el.textContent = text || '';
    el.hidden = !text;
    el.classList.toggle('error', !!isError);
  }

  function setFilesButtons(enabled) {
    for (const id of ['ov-files-open', 'ov-files-change', 'ov-files-default']) {
      const b = $(id);
      if (b) b.disabled = !enabled || filesBusy;
    }
  }

  async function refreshFilesDir() {
    if (modeNow() !== 'signedIn') return;
    const seq = ++filesSeq;
    const epoch = epochNow();
    let next;
    try {
      next = await invoke('cmd_files_dir_view');
    } catch (e) {
      next = { available: false, reason: 'gui_error', error: e };
    }
    if (seq !== filesSeq || epoch !== epochNow() || modeNow() !== 'signedIn') return;
    filesView = next;
    paintFilesDir();
  }

  function paintFilesDir() {
    const v = filesView;
    const chip = $('ov-files-chip');
    const note = $('ov-files-note');
    const actions = $('ov-files-actions');
    const setChip = (text, cls) => {
      if (!chip) return;
      chip.textContent = text;
      chip.className = 'chip ' + cls;
    };
    const setNote = (text) => {
      if (!note) return;
      note.textContent = text || '';
      note.hidden = !text;
    };
    if (!v || modeNow() !== 'signedIn') return;
    if (!v.available) {
      setChip(
        v.reason === 'daemon_unreachable'
          ? t('ov.files.chipOffline', null, 'Offline')
          : t('ov.files.chipUnavailable', null, 'Unavailable'),
        'chip-muted',
      );
      setText('ov-files-path', '—');
      setText('ov-files-setting', '—');
      const reason = v.error
        ? formatErr(v.error, 'files_dir')
        : v.reason && v.reason !== 'gui_error'
          ? formatErr(v.reason, 'files_dir')
          : t('common.unknownError', null, 'unknown error');
      setNote(
        v.reason === 'daemon_unreachable'
          ? t('ov.files.noteOffline', null, 'The device service is not running.')
          : t('ov.files.noteError', { reason }, 'Could not read the setting: ' + reason),
      );
      setFilesButtons(false);
      return;
    }
    if (!v.supported) {
      setChip(t('ov.files.chipUnavailable', null, 'Unavailable'), 'chip-muted');
      setText('ov-files-path', v.effective || '—');
      setText('ov-files-setting', '—');
      setNote(
        t(
          'ov.files.noteUnsupported',
          null,
          'The device service predates this setting — update the service to choose where incoming files land.',
        ),
      );
      hide(actions);
      return;
    }
    show(actions);
    setText('ov-files-path', v.effective || '…');
    if (!v.configured) {
      setChip(t('ov.files.chipDefault', null, 'Default'), 'chip-muted');
      setText(
        'ov-files-setting',
        t('ov.files.settingDefault', null, "Default — the signed-in user's Downloads folder"),
      );
      setNote('');
    } else {
      const perUser = v.configured.startsWith('~');
      setText(
        'ov-files-setting',
        v.configured +
          (perUser ? t('ov.files.perUserSuffix', null, ' (inside the profile of whoever is signed in)') : ''),
      );
      if (v.effective && v.configured_resolved && !samePath(v.effective, v.configured_resolved)) {
        setChip(t('ov.files.chipNotInUse', null, 'Not in use'), 'chip-warn');
        setNote(
          t(
            'ov.files.noteNotInUse',
            null,
            'The chosen folder cannot be used right now, so files land in the default folder instead. The service log says why.',
          ),
        );
      } else {
        setChip(t('ov.files.chipCustom', null, 'Custom'), 'chip-ok');
        setNote('');
      }
    }
    setFilesButtons(true);
  }

  async function filesAction(run) {
    if (filesBusy || modeNow() !== 'signedIn') return;
    const epoch = epochNow();
    filesBusy = true;
    setFilesButtons(false);
    filesMsg('');
    try {
      const text = await run();
      if (epoch !== epochNow() || modeNow() !== 'signedIn') return;
      if (text) filesMsg(text, false);
    } catch (e) {
      if (epoch !== epochNow() || modeNow() !== 'signedIn') return;
      filesMsg(formatErr(e, 'files_dir'), true);
    } finally {
      filesBusy = false;
      if (epoch === epochNow() && modeNow() === 'signedIn') {
        await refreshFilesDir();
      }
    }
  }

  function savedText(entry, value) {
    const where =
      value ||
      (entry && entry.value) ||
      t('ov.files.defaultFolderWord', null, 'the default folder');
    return entry && entry.restart_required
      ? t('ov.files.savedRestart', { where }, 'Saved: ' + where + ' — takes effect after the service restarts.')
      : t('ov.files.savedLive', { where }, 'Saved: ' + where + ' — in effect now, for the next file dropped.');
  }

  /*
   * macOS permission banner.
   *
   * Re-read on every window focus rather than polled: the grant is made in
   * System Settings, in another app, and the user comes straight back here to
   * see whether it took. Polling would either lag that or burn a timer on a
   * question whose answer only changes when the user leaves and returns.
   */
  async function refreshPermissions() {
    if (modeNow() !== 'signedIn') {
      hide($('ov-permissions'));
      return;
    }
    const seq = ++permSeq;
    const epoch = epochNow();
    let p;
    try {
      p = await invoke('cmd_permissions');
    } catch {
      return; // never let a probe failure break the overview
    }
    if (seq !== permSeq || epoch !== epochNow() || modeNow() !== 'signedIn') return;
    const banner = $('ov-permissions');
    if (!banner || !p) return;
    if (!p.applicable || (p.screen_recording && p.accessibility)) {
      hide(banner);
      return;
    }
    const screenRow = $('ov-perm-screen');
    const inputRow = $('ov-perm-input');
    if (screenRow) screenRow.hidden = p.screen_recording;
    if (inputRow) inputRow.hidden = p.accessibility;
    show(banner);
  }

  /*
   * "Grant administrator rights": a personal device that runs as the signed-in
   * user although that user is an OS administrator (signed in before sign-in
   * promoted, or the prompt was declined). Re-asked at most every 30 s off the
   * status poll, and on focus; never while a grant is running.
   */
  let grantBusy = false;
  let grantAskedAt = 0;
  function grantHintText() {
    return t(
      'ov.grantSystem.hint',
      null,
      'Sign in to your account from the tray menu ("Sign in…"): signing in grants these rights too.',
    );
  }

  async function refreshGrant(force) {
    if (modeNow() !== 'signedIn') {
      hide($('ov-grant-system'));
      return;
    }
    if (grantBusy || (!force && Date.now() - grantAskedAt < 30000)) return;
    grantAskedAt = Date.now();
    const seq = ++grantSeq;
    const epoch = epochNow();
    let g;
    try {
      g = await invoke('cmd_system_grant_state');
    } catch {
      return;
    }
    if (seq !== grantSeq || epoch !== epochNow() || modeNow() !== 'signedIn') return;
    const card = $('ov-grant-system');
    if (!card || !g) return;
    card.hidden = !g.offered;
    const btn = $('ov-btn-grant-system');
    if (btn) btn.hidden = !g.signed_in;
    // The sign-in hint comes and goes with the session; an error from a failed
    // grant stays until the next attempt.
    if (g.offered && !g.signed_in) {
      grantHintActive = true;
      grantMsg(grantHintText(), false);
    } else if (grantHintActive) {
      grantHintActive = false;
      grantMsg('', false);
    }
  }

  function grantMsg(text, isError) {
    const el = $('ov-grant-system-msg');
    if (!el) return;
    el.textContent = text;
    el.className = 'small' + (isError ? ' error' : ' muted');
    el.hidden = !text;
  }

  async function grantSystem() {
    const btn = $('ov-btn-grant-system');
    const epoch = epochNow();
    grantBusy = true;
    grantHintActive = false;
    if (btn) btn.disabled = true;
    grantMsg(t('ov.grantSystem.waiting', null, 'Waiting for your operating system to approve…'), false);
    try {
      await invoke('cmd_grant_system');
      if (epoch !== epochNow()) return;
      grantMsg('', false);
      hide($('ov-grant-system'));
      window.MeshHarbor.refreshStatus();
    } catch (e) {
      if (epoch !== epochNow()) return;
      const text = String(e);
      grantMsg(
        text.includes('no_account_session')
          ? t(
              'ov.grantSystem.needSignIn',
              null,
              'Sign in to your account first: tray menu → "Sign in…". Signing in grants these rights too.',
            )
          : formatErr(e, 'grant_system'),
        true,
      );
    } finally {
      grantBusy = false;
      if (btn) btn.disabled = false;
    }
  }

  document.addEventListener('DOMContentLoaded', () => {
    on('identityReset', resetOverviewState);
    on('auth', () => {
      paintStatus(get('status'));
      paintDeviceView(get('deviceView'));
      void refreshGrant(false);
      void refreshPermissions();
    });
    on('status', () => void refreshGrant(false));
    const grantBtn = $('ov-btn-grant-system');
    if (grantBtn) grantBtn.addEventListener('click', () => void grantSystem());
    window.addEventListener('focus', () => void refreshGrant(true));
    on('status', paintStatus);
    on('deviceView', paintDeviceView);
    // FR-84 D4 — the encoder matrix and the drop folder.
    on('deviceView', watchDaemon);
    document.addEventListener('meshharbor:lang', () => {
      paintStatus(get('status'));
      paintDeviceView(get('deviceView'));
      paintGuestViewer();
      paintOverviewInvites();
      paintEncoderCaps(encLast);
      paintFilesDir();
      if (grantHintActive) grantMsg(grantHintText(), false);
    });
    document.addEventListener('meshharbor:view', (ev) => {
      if (ev.detail !== 'overview') return;
      paintStatus(get('status'));
      if (modeNow() === 'guest') void refreshGuestSessions();
      if (modeNow() === 'guest' || modeNow() === 'signedIn') {
        void refreshOverviewInvites();
      }
      if (modeNow() !== 'signedIn' || lastDaemonKey === null) return;
      // A change made on the Settings page shows up on the way back, and a
      // matrix still waiting for the first probe resumes its poll.
      void refreshFilesDir();
      if (encPending(encLast) && encTimer === null) void refreshEncoderCaps();
    });
    document.addEventListener('visibilitychange', () => {
      if (!document.hidden && currentView() === 'overview' && modeNow() === 'signedIn' && encPending(encLast) && encTimer === null) {
        void refreshEncoderCaps();
      }
    });
    const fOpen = $('ov-files-open');
    if (fOpen) fOpen.addEventListener('click', () =>
      filesAction(async () => {
        await invoke('cmd_open_files_dir');
        return '';
      }),
    );
    const fChange = $('ov-files-change');
    if (fChange) fChange.addEventListener('click', () =>
      filesAction(async () => {
        const r = await invoke('cmd_pick_files_dir');
        return r.cancelled ? '' : savedText(r.entry, r.value);
      }),
    );
    const fDefault = $('ov-files-default');
    if (fDefault) fDefault.addEventListener('click', () =>
      filesAction(async () => {
        const entry = await invoke('cmd_files_dir_default');
        return entry.restart_required
          ? t('ov.files.backDefaultRestart', null, 'Back to the default folder after the service restarts.')
          : t('ov.files.backDefaultLive', null, 'Back to the default folder — in effect now.');
      }),
    );

    void refreshPermissions();
    window.addEventListener('focus', refreshPermissions);
    for (const [id, which] of [
      ['ov-btn-perm-screen', 'screen'],
      ['ov-btn-perm-input', 'input'],
    ]) {
      const btn = $(id);
      if (!btn) continue;
      btn.addEventListener('click', async () => {
        const epoch = epochNow();
        try {
          await invoke('cmd_request_permission', { which });
        } catch (e) {
          if (epoch !== epochNow()) return;
          pushOutput(formatErr(e, 'request_permission'));
        }
      });
    }

    // Idle Hero buttons
    const idleSignInBtn = $('ov-idle-signin-btn');
    if (idleSignInBtn) {
      idleSignInBtn.addEventListener('click', async () => {
        if (typeof window.MeshHarbor.startSignIn === 'function') {
          const deviceName =
            typeof window.MeshHarbor.resolveDeviceName === 'function'
              ? await window.MeshHarbor.resolveDeviceName('', { reauth: false })
              : (await invoke('cmd_default_device_name').catch(() => '')) || 'this-device';
          void window.MeshHarbor.startSignIn({ deviceName }).catch((e) => {
            pushOutput(formatErr(e, 'idle_signin'));
          });
        } else {
          navigate('onboarding', 'focus=login');
        }
      });
    }
    const idleJoinBtn = $('ov-idle-join-btn');
    if (idleJoinBtn) idleJoinBtn.addEventListener('click', () => navigate('onboarding', 'focus=join'));
    const idlePrefsBtn = $('ov-idle-prefs-btn');
    if (idlePrefsBtn) idlePrefsBtn.addEventListener('click', () => navigate('settings'));

    // Guest shell buttons
    const guestSignInBtn = $('ov-guest-signin-btn');
    if (guestSignInBtn) guestSignInBtn.addEventListener('click', () => navigate('onboarding', 'focus=login'));
    const guestJoinBtn = $('ov-guest-join-btn');
    if (guestJoinBtn) guestJoinBtn.addEventListener('click', () => navigate('onboarding', 'focus=join'));

    // ReauthRequired shell buttons
    const reauthSignInBtn = $('ov-reauth-signin-btn');
    if (reauthSignInBtn) {
      reauthSignInBtn.addEventListener('click', async () => {
        const auth = get ? get('auth') : null;
        const st = get ? get('status') : null;
        const profiles =
          typeof window.MeshHarbor.savedProfiles === 'function' ? window.MeshHarbor.savedProfiles() : [];
        const rejectedProf =
          profiles.find((p) => p && (p.active || p.is_active)) ||
          profiles.find((p) => p && p.credential_state === 'reauthRequired') ||
          null;
        const targetServer =
          (rejectedProf && typeof rejectedProf.server_url === 'string' && rejectedProf.server_url.trim()) ||
          (auth && typeof auth.server_url === 'string' && auth.server_url.trim()) ||
          (auth && auth.account && typeof auth.account.server_url === 'string' && auth.account.server_url.trim()) ||
          (st && typeof st.server_url === 'string' && st.server_url.trim()) ||
          '';
        if (typeof window.MeshHarbor.startSignIn === 'function') {
          const preferredName =
            (rejectedProf && rejectedProf.device_name) || (st && st.device_name) || '';
          const deviceName =
            typeof window.MeshHarbor.resolveDeviceName === 'function'
              ? await window.MeshHarbor.resolveDeviceName(preferredName, { reauth: true })
              : preferredName || (await invoke('cmd_default_device_name').catch(() => '')) || 'this-device';
          void window.MeshHarbor.startSignIn({
            reauth: true,
            server: targetServer,
            deviceName,
          }).catch(() => {});
        } else {
          navigate('onboarding', 'focus=login' + (targetServer ? '&server=' + encodeURIComponent(targetServer) : ''));
        }
      });
    }
    const reauthSignOutBtn = $('ov-reauth-signout-btn');
    if (reauthSignOutBtn) {
      reauthSignOutBtn.addEventListener('click', () => {
        if (typeof window.MeshHarbor.openSignOutDialog === 'function') {
          void window.MeshHarbor.openSignOutDialog();
        }
      });
    }
    const reauthSwitchBtn = $('ov-reauth-switch-btn');
    if (reauthSwitchBtn) {
      reauthSwitchBtn.addEventListener('click', () => {
        const profiles =
          typeof window.MeshHarbor.savedProfiles === 'function' ? window.MeshHarbor.savedProfiles() : [];
        if (profiles.length > 1 && typeof window.MeshHarbor.openManageProfiles === 'function') {
          window.MeshHarbor.openManageProfiles();
        } else if (typeof window.MeshHarbor.startSwitchAccount === 'function') {
          void window.MeshHarbor.startSwitchAccount().catch(() => {});
        } else {
          navigate('onboarding', 'focus=login');
        }
      });
    }

    const onboardBtn = $('ov-btn-onboard');
    if (onboardBtn) onboardBtn.addEventListener('click', () => navigate('onboarding'));
    const signInOwnBtn = $('ov-btn-signin-own');
    if (signInOwnBtn) signInOwnBtn.addEventListener('click', () => navigate('onboarding'));
    const reenrollBtn = $('ov-attention-reenroll');
    if (reenrollBtn) reenrollBtn.addEventListener('click', () => navigate('onboarding', 'focus=login'));
    const retireBtn = $('ov-attention-retire');
    if (retireBtn) {
      retireBtn.addEventListener('click', async () => {
        const msg = $('ov-attention-action-msg');
        const epoch = epochNow();
        retireBtn.disabled = true;
        if (msg) {
          msg.hidden = false;
          msg.textContent = t('ov.attention.retiring', null, 'Clearing expired primary configuration…');
        }
        try {
          await invoke('cmd_retire_stale_primary');
          if (epoch !== epochNow()) return;
          if (msg) {
            msg.textContent = t(
              'ov.attention.retiredOk',
              null,
              'Expired primary removed. Your active invitation is now the primary connection.',
            );
          }
          if (window.MeshHarbor.refreshStatus) void window.MeshHarbor.refreshStatus();
          if (window.MeshHarbor.refreshDeviceView) void window.MeshHarbor.refreshDeviceView();
        } catch (e) {
          if (epoch !== epochNow()) return;
          if (msg) {
            msg.textContent = formatErr(e, 'retire_primary');
          }
          retireBtn.disabled = false;
        }
      });
    }
    const manageInvBtn = $('ov-btn-manage-invites');
    if (manageInvBtn) {
      manageInvBtn.addEventListener('click', () => navigate('onboarding', 'focus=held'));
    }

    // S7 — the embedded MeshHarbor web window (WebView2 on Windows).
    const openWebBtn = $('ov-btn-open-web');
    if (openWebBtn) openWebBtn.addEventListener('click', async () => {
      const epoch = epochNow();
      try {
        await invoke('cmd_open_meshharbor');
      } catch (e) {
        if (epoch !== epochNow()) return;
        pushOutput(formatErr(e, 'open_web'));
      }
    });

    const btnCheckUpd = $('btn-check-update');
    if (btnCheckUpd) btnCheckUpd.addEventListener('click', () => void triggerCheckUpdate());
    const btnApplyUpd = $('btn-apply-update');
    if (btnApplyUpd) btnApplyUpd.addEventListener('click', () => void triggerApplyUpdate());
    const bannerApplyBtn = $('ov-update-banner-btn');
    if (bannerApplyBtn) {
      bannerApplyBtn.addEventListener('click', () => void triggerApplyUpdate());
    }

    // Read cached daemon update state on load, on daemon push/reconnect events
    // (P1-12), and when returning to Overview / warm-restoring from tray so a
    // silently pre-downloaded update immediately reveals the Install banner.
    let updateDirty = false;
    const isOverviewHidden = () =>
      typeof document !== 'undefined' &&
      (document.hidden === true || document.visibilityState === 'hidden');
    const isOverviewActive = () =>
      !isOverviewHidden() &&
      (typeof currentView !== 'function' || currentView() === 'overview');

    void pollUpdateStatus();
    window.addEventListener('focus', () => {
      if (!updatePollTimer) void pollUpdateStatus();
    });
    document.addEventListener('meshharbor:daemon-events', (ev) => {
      const detail = ev && ev.detail;
      if (!detail || (!detail.update && !detail.reconnected)) return;
      updateDirty = true;
      if (isOverviewActive()) {
        updateDirty = false;
        void pollUpdateStatus();
      }
    });
    document.addEventListener('meshharbor:view', (ev) => {
      if (ev.detail === 'overview' && (updateDirty || !updatePollTimer) && !isOverviewHidden()) {
        updateDirty = false;
        void pollUpdateStatus();
      }
    });
    document.addEventListener('visibilitychange', () => {
      if (isOverviewActive() && (updateDirty || !updatePollTimer)) {
        updateDirty = false;
        void pollUpdateStatus();
      }
    });
    document.addEventListener('meshharbor:lang', () => {
      if (lastUpdateInfo) paintUpdate(lastUpdateInfo);
    });

    // Tray's "Check for Updates" queues a structured payload via `window_mgr`
    // (replayed via `cmd_window_ready` on cold boot or `"meshharbor:window-intent"`
    // when warm) and dispatches this event.
    function consumePendingUpdateCheckResult() {
      const r = window.__meshharbor_check_update_result;
      if (!r) return;
      window.__meshharbor_check_update_result = null;
      navigate('overview');
      if (r.status) {
        paintUpdate(r.status);
        if (ACTIVE_UPDATE_STAGES.has(r.status.stage)) {
          scheduleUpdatePoll(1000);
        }
      } else if (r.error) {
        paintUpdate({
          current: lastUpdateInfo ? lastUpdateInfo.current : '',
          stage: 'failed',
          message: formatErr(r.error, 'update_check'),
        });
      } else if (r.check) {
        pushOutput(r.check);
        if (r.check.toLowerCase().includes('update available')) {
          show($('btn-apply-update'));
        }
      }
    }
    window.addEventListener('meshharbor-update-check', consumePendingUpdateCheckResult);
    consumePendingUpdateCheckResult();

    // tunnels.js broadcasts its route list; the overview only needs the count.
    document.addEventListener('meshharbor:routes', (ev) => {
      const routes = ev.detail || [];
      routesActive = routes.filter(
        (r) => r.state && r.state.state === 'active',
      ).length;
      paintCounts(get('deviceView'));
    });

    paintStatus(get('status'));
  });
})();
