// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
/*
 * Settings view: device rename, background-service management, split-config
 * cleanup and file locations (re-enrollment moved to Onboarding in S1b).
 * Status data comes from the central store; mutations go through the
 * matching cmd_* commands. Results are rendered with textContent (no
 * innerHTML) into the shared banner slot.
 */
(function () {
  'use strict';
  const { $, invoke, show, hide, setText, on, get, isPersonalSignedIn, navigate, refreshStatus } = window.MeshHarbor;
  const t = (key, params, fallback) =>
    window.MeshHarborI18n ? window.MeshHarborI18n.t(key, params) : fallback;
  let lastStatus = null;
  let lastEntries = null;
  let cfgSeq = 0;
  let cfgDirty = false;
  let renameBaseline = '';
  let serverBaseline = '';
  const dirtyCfgDrafts = new Map();
  const dirtyBasicDrafts = new Set();

  function hasDirtySettingsDrafts() {
    return dirtyCfgDrafts.size > 0 || dirtyBasicDrafts.size > 0;
  }

  // P0-1: independently owned dirty-form eviction lease for Settings drafts.
  function syncSettingsDraftLease() {
    if (window.MeshHarbor && typeof window.MeshHarbor.setLifecycleLease === 'function') {
      window.MeshHarbor.setLifecycleLease('settings_draft_dirty', hasDirtySettingsDrafts());
    }
  }

  function isOnSettingsView() {
    return (
      !window.MeshHarbor ||
      typeof window.MeshHarbor.currentView !== 'function' ||
      window.MeshHarbor.currentView() === 'settings'
    );
  }

  function epochNow() {
    return typeof get === 'function' ? get('authEpoch') : 0;
  }

  function formatErr(err, fallbackOp) {
    if (window.MeshHarbor && typeof window.MeshHarbor.formatGuiError === 'function') {
      return window.MeshHarbor.formatGuiError(err, fallbackOp);
    }
    return String(err && err.message ? err.message : err);
  }

  function isSignedInForSettings(s) {
    if (window.MeshHarbor && typeof window.MeshHarbor.appMode === 'function') {
      return window.MeshHarbor.appMode() === 'signedIn';
    }
    if (typeof isPersonalSignedIn === 'function') return Boolean(isPersonalSignedIn(s));
    const st = s !== undefined ? s : lastStatus;
    if (!st) return false;
    if (typeof st.personal_enrolled === 'boolean') return st.personal_enrolled;
    if (typeof st.enrolled === 'boolean') return st.enrolled;
    return false;
  }

  function paintAuthScopedCards(s) {
    const signedIn = isSignedInForSettings(s);
    const st = s !== undefined ? s : lastStatus;
    const enrolledIds = [
      'st-rename-card',
      'st-cfg-card',
      'st-service-card',
      'st-files-card',
      'st-log-card',
    ];
    for (const id of enrolledIds) {
      const card = $(id);
      if (card) card.hidden = !signedIn;
    }
    document.querySelectorAll('#view-settings [data-enrolled-only="true"]').forEach((el) => {
      if (el.id === 'st-split-banner' || el.id === 'cfg-restart-bar') return;
      el.hidden = !signedIn;
    });
    const splitBanner = $('st-split-banner');
    if (splitBanner) {
      splitBanner.hidden = !(signedIn && st && st.config_split);
    }
    const restartBar = $('cfg-restart-bar');
    if (restartBar) {
      if (!signedIn) {
        restartBar.hidden = true;
      } else {
        paintRestartBar();
      }
    }
    if (!signedIn) {
      setLogFollow(false);
      const follow = $('log-follow');
      if (follow) follow.checked = false;
    }
    const profilesCard = $('st-profiles-card');
    if (profilesCard) {
      const profiles =
        window.MeshHarbor && typeof window.MeshHarbor.savedProfiles === 'function'
          ? window.MeshHarbor.savedProfiles()
          : [];
      profilesCard.hidden = profiles.length === 0;
    }
  }

  function resetSettingsForIdentityChange() {
    cfgSeq += 1;
    cfgLoaded = false;
    cfgDirty = false;
    lastEntries = null;
    renameBaseline = '';
    dirtyCfgDrafts.clear();
    dirtyBasicDrafts.delete('device_name');
    syncSettingsDraftLease();
    const container = $('cfg-rows');
    if (container) container.replaceChildren();
    hide($('cfg-search-wrap'));
    const search = $('cfg-search');
    if (search) search.value = '';
    setText('cfg-search-count', '');
    const rename = $('rename-input');
    if (rename) rename.value = '';
    setText(
      'rename-sync-state',
      t(
        'st.rename.defaultHint',
        null,
        'Names synchronize live. Offline proposals wait for the server; newer website changes take precedence.',
      ),
    );
    if (window.MeshHarbor.settingsPendingRestart) {
      window.MeshHarbor.settingsPendingRestart.clear();
    }
    const res = $('settings-result');
    if (res) {
      res.hidden = true;
      res.textContent = '';
    }
    setLogFollow(false);
    const follow = $('log-follow');
    if (follow) follow.checked = false;
    const logView = $('log-view');
    if (logView) logView.textContent = t('st.log.initial', null, '(press Refresh to load)');
    setText('log-path', '—');
    paintAuthScopedCards();
  }

  function showResult(text, isError) {
    const el = $('settings-result');
    if (!el) return;
    el.hidden = false;
    el.textContent = text;
    el.className = 'banner ' + (isError ? 'banner-error' : 'banner-ok');
  }

  function paintStatus(s) {
    if (!s) return;
    lastStatus = s;
    paintAuthScopedCards(s);
    const signedIn = isSignedInForSettings(s);
    const rename = $('rename-input');
    const allowMinimalTestFill =
      (!window.MeshHarbor || typeof window.MeshHarbor.appMode !== 'function') &&
      typeof isPersonalSignedIn !== 'function' &&
      typeof s.personal_enrolled !== 'boolean' &&
      typeof s.enrolled !== 'boolean';
    if (
      rename &&
      (!rename.matches || !rename.matches(':focus')) &&
      !dirtyBasicDrafts.has('device_name') &&
      s.device_name &&
      (signedIn || allowMinimalTestFill)
    ) {
      const nextRename = s.name_sync?.proposed_name || s.device_name;
      rename.value = nextRename;
      renameBaseline = nextRename;
    }
    const ns = s.name_sync;
    const syncFailed = t('st.rename.syncFailed', null, 'synchronization failed');
    setText('rename-sync-state', ns?.state === 'pending'
      ? t('st.rename.pending', { name: s.device_name }, 'Name proposal queued; waiting for the server. Current name: ' + s.device_name)
      : ns?.state === 'failed'
        ? t('st.rename.failed', { err: ns.error || syncFailed, name: s.device_name }, 'Name not changed: ' + (ns.error || 'synchronization failed') + '. Review and submit again. Current name: ' + s.device_name)
        : ns?.state === 'unsupported' ? t('st.rename.unsupported', null, 'Server does not support name synchronization; proposal not applied.')
          : ns?.state === 'synced' ? t('st.rename.synced', null, 'Name synchronized with the server.')
          : t('st.rename.legacy', null, 'Live synchronization requires a connected, compatible daemon.'));
    setText(
      'st-service',
      s.service_kind === 'scmService'
        ? (s.service_running
            ? t('ov.device.serviceSystemRunning', null, 'System service · running')
            : t('ov.device.serviceSystemStopped', null, 'System service · stopped'))
        : s.service_kind === 'scheduledTask'
          ? (s.service_running
              ? t('ov.device.serviceUserRunning', null, 'Per-user auto-start · running')
              : t('ov.device.serviceUser', null, 'Per-user auto-start'))
          : t('ov.device.serviceNotInstalled', null, 'not installed'),
    );
    setText('st-log-dir', s.log_dir);
    setText('st-config-dir', s.config_dir);
    if (signedIn && s.config_split) show($('st-split-banner'));
    else hide($('st-split-banner'));
    // S1b: when the daemon is reachable it reports the config file it
    // actually LOADED — authoritative over the flavour-guess above.
    const dv = window.MeshHarbor.get && window.MeshHarbor.get('deviceView');
    if (dv && dv.available && dv.status && dv.status.config_path) {
      setText('st-config-dir', dv.status.config_path);
    }
    // Rename/re-enroll write the machine-wide config under an SCM install,
    // which an unelevated desktop app can't do — say so up front instead of
    // only failing on submit.
    const isScm = s.service_kind === 'scmService';
    document.querySelectorAll('.scm-hint').forEach((el) => { el.hidden = !isScm; });
  }

  /* ── S2: device configuration editor ──────────────────────────────
   * Rows come from cmd_config_entries (the daemon's editable surface);
   * each row's editor is keyed on the entry's `kind` contract:
   *   bool / tribool / enum:<a|b|c> → a <select>, applied on change;
   *   string / list / json          → text input or textarea + Save.
   * Everything is built with createElement + textContent (no innerHTML).
   *
   * FR-84 D2: an entry also carries `group` / `group_label` / `tier` /
   * `default`, and a per-key `restart_required` that is the daemon's own
   * truth (before D2 this file kept a LIVE_KEYS set of its own — a copy
   * that would have gone stale the day a third key went live). With the
   * metadata the page renders an Essentials section (open) and one
   * collapsible section per group, in the order the daemon lists them;
   * without it — a daemon older than D2 — it renders the flat list.
   */
  let cfgLoaded = false;

  /* Which sections the person left open, remembered per user. No record
   * yet = the defaults: Essentials open, every group collapsed. */
  const OPEN_GROUPS_KEY = 'meshharbor-desktop:settings:open-groups';
  const ESSENTIALS_ID = '__essentials';

  function readOpenGroups() {
    try {
      const raw = localStorage.getItem(OPEN_GROUPS_KEY);
      if (raw === null) return null;
      const arr = JSON.parse(raw);
      return new Set(Array.isArray(arr) ? arr.filter((s) => typeof s === 'string') : []);
    } catch {
      return null;
    }
  }

  function writeOpenGroups(set) {
    try { localStorage.setItem(OPEN_GROUPS_KEY, JSON.stringify([...set])); } catch {}
  }

  function defaultOpen(id) {
    const remembered = readOpenGroups();
    return remembered ? remembered.has(id) : id === ESSENTIALS_ID;
  }

  /* `toggle` fires (asynchronously) for programmatic open/close too — a
   * search opening the sections it matched, the initial render — and none
   * of those is a preference. Count the programmatic changes and release
   * the guard on a later task, which runs after the queued toggle events. */
  let programmaticToggles = 0;
  function withProgrammaticToggles(fn) {
    programmaticToggles += 1;
    try { fn(); } finally {
      setTimeout(() => { programmaticToggles -= 1; }, 0);
    }
  }

  /* Keys saved this session whose change waits for a service restart. The
   * sticky bar above the cards counts them. FR-84 D3 mounts its "Apply
   * now" control in `actionsSlot()` and calls `clear()` once the daemon is
   * back — the hook is `window.MeshHarbor.settingsPendingRestart`. */
  const pendingRestart = new Set();

  function paintRestartBar() {
    const bar = $('cfg-restart-bar');
    if (!bar) return;
    const n = pendingRestart.size;
    if (n === 0) { hide(bar); return; }
    setText(
      'cfg-restart-text',
      n === 1
        ? t('st.restart.one', null, '1 change takes effect after the service restarts.')
        : t('st.restart.many', { n }, n + ' changes take effect after the service restarts.'),
    );
    show(bar);
  }

  window.MeshHarbor.settingsPendingRestart = {
    keys: () => [...pendingRestart],
    add(key) { pendingRestart.add(key); paintRestartBar(); },
    clear() { pendingRestart.clear(); paintRestartBar(); },
    actionsSlot: () => $('cfg-restart-actions'),
  };

  /* ── FR-84 D3: Apply now — the daemon restarts itself under its supervisor
   *
   * `cmd_restart_daemon` asks; the DAEMON decides. It refuses when it cannot
   * prove a supervisor (an orphan `meshharbord run` would go offline rather
   * than restart), when `local_restart_enabled` is off, while a recording
   * runs, or within 30 s of its last restart — and every refusal is shown
   * verbatim. Accepted, the old process keeps answering for a moment, so
   * `cmd_restart_wait` waits for a DIFFERENT process rather than for
   * "reachable", and when the answer says `restart_by: 'caller'` (the Windows Scheduled
   * Task) it runs `meshharbord service start` itself whenever nothing answers.
   * Once the new daemon is up, the pending set clears and the entries reload
   * from the file the new process read. */
  let applying = false;

  function restartRefusalText(r) {
    if (r.predates) {
      return t('st.restart.predates', null, 'This service predates Apply now — restart it from Background service.');
    }
    return t('st.restart.refused', { refusal: r.refusal }, 'Not restarted — ' + r.refusal);
  }

  /* Wait for the relaunched daemon (≤ 60 s, Rust side): its pid, or throws.
   * "Relaunched" = another PROCESS (pid + start time — Windows may hand the
   * new daemon the old pid), never merely "reachable". */
  async function waitForDaemon(r) {
    return invoke('cmd_restart_wait', {
      oldPid: r.pid,
      oldStartedAtMs: r.started_at_ms,
      restartBy: r.restart_by,
      // #1684 — wait as long as the supervisor says the relaunch may take
      // (systemd: TimeoutStopSec + RestartSec). null/undefined ⇒ the 60 s
      // floor, i.e. today's behaviour.
      restartWithinS: r.restart_within_s ?? null,
    });
  }

  /* The ONE restart flow in the app — Settings' Apply now and the Welcome
   * tour (FR-84 D6) both call it, as `window.MeshHarbor.restartDaemon`. Ask,
   * then wait for a DIFFERENT process. Resolves (never rejects):
   *   {ok: true}                               the new daemon answers;
   *   {ok: false, stage, message}              refused ('refused', verbatim),
   *                                            not asked ('ask'), or not back
   *                                            ('wait');
   *   {ok: false, manual: true, stage, message} the service predates the verb.
   * `progress(text)` receives each stage for the caller's status line. On
   * success every key that was waiting for a restart is in force, so the
   * shared pending set clears here, whoever asked. */
  async function restartDaemon(reason, progress) {
    const say = typeof progress === 'function' ? progress : () => {};
    const epoch = epochNow();
    say(t('st.restart.asking', null, 'Asking the service to restart…'));
    let r;
    try {
      r = await invoke('cmd_restart_daemon', { reason });
    } catch (e) {
      return {
        ok: false,
        stage: 'ask',
        message: formatErr(e, 'restart_daemon'),
      };
    }
    if (epoch !== epochNow()) {
      return { ok: false, stage: 'ask', message: t('err.cancelled', null, 'Cancelled.') };
    }
    if (!r.started) {
      return {
        ok: false,
        manual: !!r.predates,
        stage: 'refused',
        message: restartRefusalText(r),
      };
    }
    say(
      r.restart_by === 'caller'
        ? t('st.restart.restartingCaller', null, 'Restarting the service — starting it again…')
        : t('st.restart.restartingSup', { supervisor: r.supervisor }, 'Restarting the service (' + r.supervisor + ')…'),
    );
    try {
      await waitForDaemon(r);
    } catch (e) {
      if (epoch === epochNow()) void refreshStatus();
      return {
        ok: false,
        stage: 'wait',
        message: formatErr(e, 'restart_wait'),
      };
    }
    if (epoch !== epochNow()) {
      return { ok: false, stage: 'wait', message: t('err.cancelled', null, 'Cancelled.') };
    }
    window.MeshHarbor.settingsPendingRestart.clear();
    void refreshStatus();
    return { ok: true };
  }
  window.MeshHarbor.restartDaemon = restartDaemon;

  async function applyNow(btn) {
    if (applying) return;
    applying = true;
    const keys = window.MeshHarbor.settingsPendingRestart.keys();
    btn.disabled = true;
    try {
      const res = await restartDaemon(
        keys.length ? 'settings: ' + keys.join(', ') : 'settings',
        (text) => setText('cfg-restart-text', text),
      );
      if (!res.ok) {
        setText('cfg-restart-text', res.message);
        return;
      }
      await loadCfg(true);
      showResult(t('st.restart.done', null, 'Service restarted — your changes are in effect.'), false);
    } finally {
      applying = false;
      btn.disabled = false;
    }
  }

  function mountApplyNow() {
    const slot = window.MeshHarbor.settingsPendingRestart.actionsSlot();
    if (!slot || $('btn-apply-now')) return;
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.id = 'btn-apply-now';
    btn.textContent = t('st.restart.applyNow', null, 'Apply now');
    btn.title = t('st.restart.applyNowTip', null, 'Restart the device service so the saved changes take effect');
    btn.addEventListener('click', () => void applyNow(btn));
    slot.appendChild(btn);
  }

  function cfgRowStatus(row) {
    return row.querySelector('.cfg-row-status');
  }

  /* "Modified" = the value differs from the built-in default the daemon
   * reports. `default` is absent both for a key that is unset by default
   * (the tribools) and from a daemon older than D2 — so the claim is only
   * made once `group` says the metadata is there at all. */
  function isModified(entry) {
    if (!entry.group) return false;
    const v = entry.value == null ? null : String(entry.value);
    const d = entry.default == null ? null : String(entry.default);
    return v !== d;
  }

  function paintModified(row, entry) {
    const chip = row.querySelector('.cfg-row-mod');
    if (!chip) return;
    chip.hidden = !isModified(entry);
    const group = row.closest('details.cfg-group');
    if (group) refreshGroupBadge(group);
  }

  function refreshGroupBadge(group) {
    const changed = group.querySelectorAll('.cfg-row-mod:not([hidden])').length;
    const badge = group.querySelector('.cfg-group-changed');
    if (!badge) return;
    badge.hidden = changed === 0;
    badge.textContent = t('st.cfg.changedCount', { n: changed }, changed + ' changed');
  }

  async function applyCfg(key, raw, row) {
    if (!isSignedInForSettings()) return null;
    // Empty text/selection = clear the key back to its default. The
    // bool/enum selects never produce '' — only tribool/text kinds do.
    const value = raw === '' ? null : raw;
    const status = cfgRowStatus(row);
    const epoch = epochNow();
    try {
      const entry = await invoke('cmd_config_set', { key, value });
      if (!isSignedInForSettings() || epoch !== epochNow()) return null;
      if (entry.restart_required) {
        status.textContent = t('st.cfg.savedRestart', null, 'Saved — takes effect after the service restarts.');
        window.MeshHarbor.settingsPendingRestart.add(key);
      } else {
        status.textContent = t('st.cfg.savedLive', null, 'Saved — in effect now, no restart needed.');
      }
      status.classList.remove('error');
      paintModified(row, entry);
      if (lastEntries) {
        const idx = lastEntries.findIndex((e) => e.key === entry.key);
        if (idx >= 0) lastEntries[idx] = entry;
      }
      return entry;
    } catch (e) {
      if (!isSignedInForSettings() || epoch !== epochNow()) return null;
      status.textContent = formatErr(e, 'config_set');
      status.classList.add('error');
      return null;
    }
  }

  function makeSelect(options, current) {
    const sel = document.createElement('select');
    for (const opt of options) {
      const o = document.createElement('option');
      o.value = opt.value;
      o.textContent = opt.label;
      sel.appendChild(o);
    }
    sel.value = current;
    return sel;
  }

  function cfgRow(entry) {
    const row = document.createElement('div');
    row.className = 'cfg-row';
    row.style.margin = '10px 0 0';
    row.dataset.key = entry.key;
    // What the search box matches against: the key and the description.
    row.dataset.search = (entry.key + ' ' + (entry.description || '')).toLowerCase();

    const head = document.createElement('div');
    const key = document.createElement('span');
    key.className = 'mono small';
    key.textContent = entry.key;
    head.appendChild(key);
    const mod = document.createElement('span');
    mod.className = 'chip cfg-chip-mod cfg-row-mod';
    mod.textContent = t('st.cfg.modified', null, 'modified');
    mod.hidden = !isModified(entry);
    head.appendChild(mod);
    row.appendChild(head);

    const desc = document.createElement('p');
    desc.className = 'muted small';
    desc.style.margin = '2px 0 4px';
    desc.textContent = entry.description;
    row.appendChild(desc);

    const controls = document.createElement('div');
    controls.className = 'actions';
    const val = entry.value == null ? '' : entry.value;

    if (entry.kind === 'bool') {
      const sel = makeSelect(
        [
          { value: 'true', label: t('common.on', null, 'on') },
          { value: 'false', label: t('common.off', null, 'off') },
        ],
        val || 'false',
      );
      sel.addEventListener('change', () => void applyCfg(entry.key, sel.value, row));
      controls.appendChild(sel);
    } else if (entry.kind === 'tribool') {
      const sel = makeSelect(
        [
          { value: '', label: t('common.default', null, 'default') },
          { value: 'true', label: t('common.on', null, 'on') },
          { value: 'false', label: t('common.off', null, 'off') },
        ],
        val,
      );
      sel.addEventListener('change', () => void applyCfg(entry.key, sel.value, row));
      controls.appendChild(sel);
    } else if (entry.kind.startsWith('enum:')) {
      const opts = entry.kind
        .slice('enum:'.length)
        .split('|')
        .map((v) => ({ value: v, label: v }));
      const sel = makeSelect(opts, val || opts[0].value);
      sel.addEventListener('change', () => void applyCfg(entry.key, sel.value, row));
      controls.appendChild(sel);
    } else if (entry.kind === 'json') {
      const ta = document.createElement('textarea');
      ta.rows = 4;
      ta.spellcheck = false;
      ta.className = 'mono small';
      ta.style.width = '100%';
      let baseline = '';
      try {
        baseline = val ? JSON.stringify(JSON.parse(val), null, 2) : '';
      } catch {
        baseline = val;
      }
      if (dirtyCfgDrafts.has(entry.key)) {
        const draftVal = dirtyCfgDrafts.get(entry.key);
        if (draftVal === baseline) {
          dirtyCfgDrafts.delete(entry.key);
        } else {
          ta.value = draftVal;
        }
      }
      if (!dirtyCfgDrafts.has(entry.key)) {
        ta.value = baseline;
      }
      ta.addEventListener('input', () => {
        if (ta.value !== baseline) {
          dirtyCfgDrafts.set(entry.key, ta.value);
        } else {
          dirtyCfgDrafts.delete(entry.key);
        }
        syncSettingsDraftLease();
      });
      const save = document.createElement('button');
      save.type = 'button';
      save.textContent = t('common.save', null, 'Save');
      save.addEventListener('click', async () => {
        save.disabled = true;
        const entryBack = await applyCfg(entry.key, ta.value.trim(), row);
        if (entryBack) {
          let nextBase = '';
          if (entryBack.value) {
            try { nextBase = JSON.stringify(JSON.parse(entryBack.value), null, 2); } catch { nextBase = entryBack.value; }
          }
          baseline = nextBase;
          ta.value = nextBase;
          dirtyCfgDrafts.delete(entry.key);
          syncSettingsDraftLease();
        }
        save.disabled = false;
      });
      const wrap = document.createElement('div');
      wrap.style.width = '100%';
      wrap.appendChild(ta);
      controls.appendChild(wrap);
      controls.appendChild(save);
    } else {
      // string / list — one-line text input + Save.
      const input = document.createElement('input');
      input.type = 'text';
      input.spellcheck = false;
      input.className = 'mono small';
      let baseline = val;
      if (dirtyCfgDrafts.has(entry.key)) {
        const draftVal = dirtyCfgDrafts.get(entry.key);
        if (draftVal === baseline) {
          dirtyCfgDrafts.delete(entry.key);
        } else {
          input.value = draftVal;
        }
      }
      if (!dirtyCfgDrafts.has(entry.key)) {
        input.value = baseline;
      }
      input.style.flex = '1';
      if (entry.kind === 'list') {
        input.placeholder = t('st.cfg.listPlaceholder', null, 'e.g. 192.168.1.0/24, 10.0.0.0/8');
      }
      input.addEventListener('input', () => {
        if (input.value !== baseline) {
          dirtyCfgDrafts.set(entry.key, input.value);
        } else {
          dirtyCfgDrafts.delete(entry.key);
        }
        syncSettingsDraftLease();
      });
      const save = document.createElement('button');
      save.type = 'button';
      save.textContent = t('common.save', null, 'Save');
      const submit = async () => {
        save.disabled = true;
        const entryBack = await applyCfg(entry.key, input.value.trim(), row);
        if (entryBack) {
          baseline = entryBack.value == null ? '' : entryBack.value;
          input.value = baseline;
          dirtyCfgDrafts.delete(entry.key);
          syncSettingsDraftLease();
        }
        save.disabled = false;
      };
      save.addEventListener('click', submit);
      input.addEventListener('keydown', (ev) => {
        if (ev.key === 'Enter') { ev.preventDefault(); void submit(); }
      });
      controls.appendChild(input);
      controls.appendChild(save);
    }
    row.appendChild(controls);

    const status = document.createElement('p');
    status.className = 'muted small cfg-row-status';
    status.style.margin = '2px 0 0';
    row.appendChild(status);
    return row;
  }

  /* One collapsible section. `entries` are rendered in the order given —
   * the daemon's display order — and the summary carries the key count and
   * a "N changed" badge. */
  function cfgGroup(id, label, entries, open, hint) {
    const det = document.createElement('details');
    det.className = 'cfg-group';
    det.dataset.group = id;

    const sum = document.createElement('summary');
    const name = document.createElement('span');
    name.className = 'cfg-group-name';
    name.textContent = label;
    const count = document.createElement('span');
    count.className = 'muted small cfg-group-count';
    count.textContent = entries.length === 1
      ? t('st.cfg.keyOne', { n: entries.length }, entries.length + ' key')
      : t('st.cfg.keyMany', { n: entries.length }, entries.length + ' keys');
    const changed = document.createElement('span');
    changed.className = 'chip cfg-chip-mod cfg-group-changed';
    changed.hidden = true;
    sum.append(name, count, changed);
    det.appendChild(sum);

    if (hint) {
      const p = document.createElement('p');
      p.className = 'muted small';
      p.style.margin = '0';
      p.textContent = hint;
      det.appendChild(p);
    }
    const body = document.createElement('div');
    body.className = 'cfg-group-body';
    for (const entry of entries) body.appendChild(cfgRow(entry));
    det.appendChild(body);
    refreshGroupBadge(det);

    det.addEventListener('toggle', () => {
      if (programmaticToggles > 0) return;
      const set = readOpenGroups() || new Set([ESSENTIALS_ID]);
      if (det.open) set.add(id);
      else set.delete(id);
      writeOpenGroups(set);
    });
    withProgrammaticToggles(() => { det.open = open; });
    return det;
  }

  function renderCfg(entries) {
    lastEntries = entries;
    const container = $('cfg-rows');
    const searchWrap = $('cfg-search-wrap');
    container.replaceChildren();
    const grouped = entries.some((e) => e.group);
    if (!grouped) {
      // A daemon older than FR-84 D2 names no groups: the flat list, as before.
      hide(searchWrap);
      for (const entry of entries) container.appendChild(cfgRow(entry));
      return;
    }
    show(searchWrap);

    // Essentials first and open: the handful of keys a person decides on.
    const essentials = entries.filter((e) => e.tier === 'essential');
    container.appendChild(
      cfgGroup(
        ESSENTIALS_ID,
        t('st.cfg.essentials', null, 'Essentials'),
        essentials,
        defaultOpen(ESSENTIALS_ID),
        t('st.cfg.essentialsHint', null, 'The switches most people decide on. Everything else is below, grouped.'),
      ),
    );

    // Then one section per group, collapsed, in the order the daemon lists
    // them (it emits the surface in its display order, so no order table
    // lives here). Essentials are not repeated inside their group.
    const groups = new Map();
    for (const e of entries) {
      if (e.tier === 'essential') continue;
      if (!groups.has(e.group)) groups.set(e.group, { label: e.group_label || e.group, entries: [] });
      groups.get(e.group).entries.push(e);
    }
    for (const [id, g] of groups) {
      container.appendChild(cfgGroup(id, g.label, g.entries, defaultOpen(id)));
    }
    applySearch();
  }

  /* Filters rows by key + description across every section, opens the
   * sections that hold a match and hides the ones that don't; clearing the
   * box brings every row back and restores the remembered open state. */
  let searching = false;

  function applySearch() {
    const input = $('cfg-search');
    const container = $('cfg-rows');
    if (!input || !container) return;
    const q = input.value.trim().toLowerCase();
    const wasSearching = searching;
    searching = q !== '';
    const groups = container.querySelectorAll('details.cfg-group');
    if (!searching) {
      withProgrammaticToggles(() => {
        for (const det of groups) {
          det.hidden = false;
          for (const row of det.querySelectorAll('.cfg-row')) row.hidden = false;
          if (wasSearching) det.open = defaultOpen(det.dataset.group);
        }
      });
      setText('cfg-search-count', '');
      return;
    }
    let total = 0;
    withProgrammaticToggles(() => {
      for (const det of groups) {
        let hits = 0;
        for (const row of det.querySelectorAll('.cfg-row')) {
          const hit = (row.dataset.search || '').includes(q);
          row.hidden = !hit;
          if (hit) hits += 1;
        }
        det.hidden = hits === 0;
        if (hits > 0) det.open = true;
        total += hits;
      }
    });
    setText(
      'cfg-search-count',
      total === 0
        ? t('st.cfg.matchNone', null, 'No keys match.')
        : total === 1
          ? t('st.cfg.matchOne', { n: total }, total + ' key matches')
          : t('st.cfg.matchMany', { n: total }, total + ' keys match'),
    );
  }

  async function loadCfg(force) {
    if (!isSignedInForSettings()) return;
    if (cfgLoaded && !force) return;
    const container = $('cfg-rows');
    if (!container) return;
    const mine = ++cfgSeq;
    const epoch = get ? get('authEpoch') : 0;
    try {
      const entries = await invoke('cmd_config_entries');
      if (mine !== cfgSeq || !isSignedInForSettings() || (get && get('authEpoch') !== epoch)) return;
      renderCfg(entries);
      cfgLoaded = true;
      cfgDirty = false;
      syncSettingsDraftLease();
    } catch (e) {
      if (mine !== cfgSeq || !isSignedInForSettings() || (get && get('authEpoch') !== epoch)) return;
      container.replaceChildren();
      const p = document.createElement('p');
      p.className = 'muted small';
      p.textContent = formatErr(e, 'config_entries');
      const retry = document.createElement('button');
      retry.type = 'button';
      retry.textContent = t('common.retry', null, 'Retry');
      retry.addEventListener('click', () => void loadCfg(true));
      container.appendChild(p);
      container.appendChild(retry);
    }
  }

  /* ── S2: log viewer — bounded TailLog polls, client-side filter ──── */
  let logTimer = null;
  let logFollowWanted = false;

  function isDocHidden() {
    return (
      typeof document !== 'undefined' &&
      (document.hidden === true || document.visibilityState === 'hidden')
    );
  }

  function stopLogTimer() {
    if (logTimer) {
      clearInterval(logTimer);
      logTimer = null;
    }
  }

  function syncLogTimer() {
    stopLogTimer();
    const onSettings =
      !window.MeshHarbor ||
      typeof window.MeshHarbor.currentView !== 'function' ||
      window.MeshHarbor.currentView() === 'settings';
    if (logFollowWanted && isSignedInForSettings() && onSettings && !isDocHidden()) {
      logTimer = setInterval(() => {
        if (isDocHidden()) {
          stopLogTimer();
          return;
        }
        void refreshLog();
      }, 3000);
    }
  }

  async function refreshLog() {
    if (!isSignedInForSettings()) {
      setLogFollow(false);
      return;
    }
    const sourceEl = $('log-source');
    const view = $('log-view');
    if (!sourceEl || !view) return;
    const epoch = epochNow();
    try {
      const r = await invoke('cmd_tail_log', { source: sourceEl.value, maxBytes: 32768 });
      if (!isSignedInForSettings() || epoch !== epochNow()) return;
      setText('log-path', t('st.log.meta', { path: r.path, size: r.size }, r.path + ' · ' + r.size + ' bytes'));
      const filterEl = $('log-filter');
      const filter = ((filterEl && filterEl.value) || '').trim().toLowerCase();
      const lines = r.content.split('\n');
      const shown = filter
        ? lines.filter((l) => l.toLowerCase().includes(filter))
        : lines;
      // Keep the view pinned to the tail unless the operator scrolled up.
      const atBottom = view.scrollHeight - view.scrollTop - view.clientHeight < 32;
      view.textContent = shown.join('\n').trim() || t('st.log.noMatch', null, '(no matching lines)');
      if (atBottom) view.scrollTop = view.scrollHeight;
    } catch (e) {
      if (!isSignedInForSettings() || epoch !== epochNow()) return;
      setText('log-path', '—');
      view.textContent = formatErr(e, 'tail_log');
    }
  }

  function setLogFollow(onOff) {
    logFollowWanted = Boolean(onOff);
    syncLogTimer();
  }

  function paintAppearanceButtons(activeTheme) {
    const group = $('st-appearance-group');
    if (!group || !group.querySelectorAll) return;
    const current =
      activeTheme ||
      (document.body && document.body.dataset && document.body.dataset.theme) ||
      (window.MeshHarbor && window.MeshHarbor.get && window.MeshHarbor.get('appearance')) ||
      'system';
    group.querySelectorAll('[data-appearance]').forEach((btn) => {
      const isCurrent = btn.dataset.appearance === current;
      btn.classList.toggle('is-active', isCurrent);
      btn.classList.toggle('active', isCurrent);
      btn.setAttribute('aria-pressed', isCurrent ? 'true' : 'false');
    });
  }

  function validateServerUrlStrict(raw) {
    if (window.MeshHarbor && typeof window.MeshHarbor.validateDefaultServerUrl === 'function') {
      return window.MeshHarbor.validateDefaultServerUrl(raw);
    }
    const val = String(raw || '').trim();
    if (!val) return { ok: true, value: '' };
    if (/[\s\u0000-\u001f\u007f?#]/.test(val)) return { ok: false, value: val };
    const m = /^(https?):\/\/(.*)$/i.exec(val);
    if (!m) return { ok: false, value: val };
    const scheme = m[1].toLowerCase();
    const rest = m[2];
    if (!rest) return { ok: false, value: val };
    const slashIdx = rest.indexOf('/');
    const authority = slashIdx >= 0 ? rest.slice(0, slashIdx) : rest;
    if (!authority || authority.includes('@')) return { ok: false, value: val };
    let host = '';
    if (authority.startsWith('[')) {
      const m6 = /^\[([^\]]+)\](?::(\d+))?$/.exec(authority);
      if (!m6) return { ok: false, value: val };
      if (m6[2] !== undefined) {
        const port = Number(m6[2]);
        if (!Number.isInteger(port) || port < 1 || port > 65535) return { ok: false, value: val };
      }
      host = '[' + m6[1].toLowerCase() + ']';
    } else {
      const mh = /^([^:\[\]]+)(?::(\d+))?$/.exec(authority);
      if (!mh) return { ok: false, value: val };
      if (mh[2] !== undefined) {
        const port = Number(mh[2]);
        if (!Number.isInteger(port) || port < 1 || port > 65535) return { ok: false, value: val };
      }
      host = mh[1].toLowerCase();
      if (!host || host.startsWith('.') || host.endsWith('.') || host.includes('..')) {
        return { ok: false, value: val };
      }
    }
    const isLoopback = host === 'localhost' || host === '127.0.0.1' || host === '[::1]';
    if (scheme === 'http' && !isLoopback) return { ok: false, value: val };
    if (typeof URL === 'function') {
      try {
        const parsed = new URL(val);
        if (parsed.username || parsed.password || parsed.search || parsed.hash) {
          return { ok: false, value: val };
        }
      } catch (_) {
        return { ok: false, value: val };
      }
    }
    return { ok: true, value: val };
  }

  function wireBasicPreferences() {
    const group = $('st-appearance-group');
    if (group && group.querySelectorAll) {
      const btns = [...group.querySelectorAll('[data-appearance]')];
      btns.forEach((btn) => {
        btn.addEventListener('click', () => {
          const next = btn.dataset.appearance || 'system';
          paintAppearanceButtons(next);
          if (window.MeshHarbor && typeof window.MeshHarbor.setAppearance === 'function') {
            void window.MeshHarbor.setAppearance(next);
          }
        });
      });
      group.addEventListener('keydown', (ev) => {
        if (!ev || (ev.key !== 'ArrowLeft' && ev.key !== 'ArrowRight')) return;
        if (!btns.length) return;
        ev.preventDefault();
        const idx = btns.indexOf(document.activeElement);
        const curIdx = idx >= 0 ? idx : Math.max(0, btns.findIndex((b) => b.getAttribute('aria-pressed') === 'true'));
        const nextIdx = ev.key === 'ArrowRight' ? (curIdx + 1) % btns.length : (curIdx - 1 + btns.length) % btns.length;
        const nextBtn = btns[nextIdx];
        if (nextBtn) {
          if (typeof nextBtn.focus === 'function') nextBtn.focus();
          nextBtn.click();
        }
      });
      paintAppearanceButtons();
    }

    const serverCard = $('st-default-server-card');
    if (serverCard) {
      const input =
        $('st-default-server-input') ||
        $('st-server-input') ||
        (serverCard.querySelector && serverCard.querySelector('input'));
      const saveBtn =
        $('st-default-server-save') ||
        $('st-server-save') ||
        (serverCard.querySelector && serverCard.querySelector('button[type="submit"], button'));
      const form = serverCard.querySelector ? serverCard.querySelector('form') : null;
      let statusEl =
        $('st-default-server-status') ||
        $('st-server-status') ||
        $('st-server-msg') ||
        (serverCard.querySelector && serverCard.querySelector('[role="status"], .st-server-status'));
      if (!statusEl && typeof document.createElement === 'function') {
        statusEl = document.createElement('p');
        statusEl.className = 'muted small';
        statusEl.setAttribute('role', 'status');
        statusEl.hidden = true;
        serverCard.appendChild(statusEl);
      }
      if (input && window.MeshHarbor && typeof window.MeshHarbor.getDefaultServerUrl === 'function') {
        serverBaseline = window.MeshHarbor.getDefaultServerUrl();
        input.value = serverBaseline;
      }
      if (input && typeof input.addEventListener === 'function') {
        input.addEventListener('input', () => {
          if (input.value !== serverBaseline) dirtyBasicDrafts.add('default_server');
          else dirtyBasicDrafts.delete('default_server');
          syncSettingsDraftLease();
        });
      }
      let savingServer = false;
      const saveServer = async () => {
        if (!input || savingServer) return;
        const checked = validateServerUrlStrict(input.value);
        if (!checked.ok) {
          if (statusEl) {
            statusEl.textContent = t('err.serverUrlInvalid', null, 'Enter a valid server URL.');
            statusEl.className = 'error small';
            statusEl.hidden = false;
          }
          return;
        }
        savingServer = true;
        if (saveBtn) saveBtn.disabled = true;
        if (statusEl) {
          statusEl.hidden = true;
          statusEl.textContent = '';
        }
        try {
          let persisted = checked.value;
          if (window.MeshHarbor && typeof window.MeshHarbor.setDefaultServerUrl === 'function') {
            persisted = await window.MeshHarbor.setDefaultServerUrl(checked.value);
          } else {
            const res = await invoke('cmd_default_server_set', { url: checked.value || null });
            persisted = typeof res === 'string' ? res.trim() : '';
          }
          serverBaseline = persisted || '';
          input.value = serverBaseline;
          dirtyBasicDrafts.delete('default_server');
          syncSettingsDraftLease();
          if (statusEl) {
            statusEl.textContent = t('st.server.saved', null, 'Saved');
            statusEl.className = 'muted small';
            statusEl.hidden = false;
          }
        } catch (e) {
          if (statusEl) {
            statusEl.textContent = formatErr(e, 'default_server_set');
            statusEl.className = 'error small';
            statusEl.hidden = false;
          }
        } finally {
          savingServer = false;
          if (saveBtn) saveBtn.disabled = false;
        }
      };
      if (form) {
        form.addEventListener('submit', (ev) => {
          ev.preventDefault();
          void saveServer();
        });
      } else if (saveBtn) {
        saveBtn.addEventListener('click', () => void saveServer());
      }
      document.addEventListener('meshharbor:default-server', (ev) => {
        const nextVal = ev && typeof ev.detail === 'string' ? ev.detail : '';
        serverBaseline = nextVal;
        if (!input || dirtyBasicDrafts.has('default_server') || (typeof input.matches === 'function' && input.matches(':focus'))) return;
        if (input.value !== nextVal) input.value = nextVal;
      });
    }

    const profilesCard = $('st-profiles-card');
    if (profilesCard) {
      const manageBtn =
        $('st-profiles-manage-btn') ||
        $('st-manage-profiles-btn') ||
        (profilesCard.querySelector && profilesCard.querySelector('button'));
      if (manageBtn) {
        manageBtn.addEventListener('click', () => {
          if (window.MeshHarbor && typeof window.MeshHarbor.openManageProfiles === 'function') {
            window.MeshHarbor.openManageProfiles();
          }
        });
      }
    }
  }

  document.addEventListener('meshharbor:view', (ev) => {
    if (ev.detail === 'settings') {
      paintAuthScopedCards();
      paintAppearanceButtons();
      const srvInput = $('st-default-server-input') || $('st-server-input');
      if (
        srvInput &&
        !dirtyBasicDrafts.has('default_server') &&
        (!srvInput.matches || !srvInput.matches(':focus')) &&
        window.MeshHarbor &&
        typeof window.MeshHarbor.getDefaultServerUrl === 'function'
      ) {
        serverBaseline = window.MeshHarbor.getDefaultServerUrl();
        srvInput.value = serverBaseline;
      }
      if (isSignedInForSettings()) void loadCfg(cfgDirty);
    } else {
      // Leaving Settings pauses a running follow (checkbox state stays).
      setLogFollow(false);
      const follow = $('log-follow');
      if (follow) follow.checked = false;
    }
  });

  document.addEventListener('meshharbor:appearance', (ev) => {
    paintAppearanceButtons(ev && ev.detail);
  });

  document.addEventListener('DOMContentLoaded', () => {
    wireBasicPreferences();
    paintAuthScopedCards();
    on('identityReset', resetSettingsForIdentityChange);
    on('auth', () => {
      paintAuthScopedCards();
      if (
        isSignedInForSettings() &&
        window.MeshHarbor.currentView &&
        window.MeshHarbor.currentView() === 'settings'
      ) {
        void loadCfg(false);
      }
    });
    on('status', paintStatus);
    // Reuse the existing 2-second LocalAPI poll, not an extra service probe.
    on('deviceView', dv => {
      const s = get('status');
      if (s && dv && dv.available && dv.status) {
        paintStatus({ ...s, device_name: dv.status.name, name_sync: dv.status.name_sync });
      }
    });

    const renameInputEl = $('rename-input');
    if (renameInputEl && typeof renameInputEl.addEventListener === 'function') {
      renameInputEl.addEventListener('input', () => {
        if (renameInputEl.value !== renameBaseline) dirtyBasicDrafts.add('device_name');
        else dirtyBasicDrafts.delete('device_name');
        syncSettingsDraftLease();
      });
    }
    const renameForm = $('rename-form');
    if (renameForm) renameForm.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      if (!isSignedInForSettings()) return;
      const renameInput = $('rename-input');
      const name = renameInput ? renameInput.value.trim() : '';
      if (!name) return;
      const epoch = epochNow();
      try {
        const report = await invoke('cmd_set_device_name', { name });
        if (!isSignedInForSettings() || epoch !== epochNow()) return;
        renameBaseline = name;
        dirtyBasicDrafts.delete('device_name');
        syncSettingsDraftLease();
        paintStatus(report);
        showResult(
          t('st.rename.queued', null, 'Name proposal queued; the canonical name changes after server acceptance.'),
          false,
        );
        void refreshStatus();
      } catch (e) {
        if (!isSignedInForSettings() || epoch !== epochNow()) return;
        showResult(formatErr(e, 'set_device_name'), true);
      }
    });

    // S1b: enrollment consolidated into Onboarding — this card just links.
    const onboardBtn = $('btn-goto-onboarding');
    if (onboardBtn) onboardBtn.addEventListener('click', () => navigate('onboarding'));

    // S1b: the split-config banner's cleanup action — the DAEMON archives
    // the stale copy (identity-guarded, never deletes).
    const cleanupBtn = $('btn-config-cleanup');
    if (cleanupBtn) cleanupBtn.addEventListener('click', async () => {
      if (!isSignedInForSettings()) return;
      const epoch = epochNow();
      cleanupBtn.disabled = true;
      try {
        const detail = await invoke('cmd_config_cleanup');
        if (!isSignedInForSettings() || epoch !== epochNow()) return;
        showResult(t('st.cleanup.done', { detail }, 'Cleaned up: ' + detail), false);
        void refreshStatus();
      } catch (e) {
        if (!isSignedInForSettings() || epoch !== epochNow()) return;
        showResult(formatErr(e, 'config_cleanup'), true);
      } finally {
        cleanupBtn.disabled = false;
      }
    });

    const svcInstallBtn = $('btn-service-install');
    if (svcInstallBtn) svcInstallBtn.addEventListener('click', async () => {
      if (!isSignedInForSettings()) return;
      const epoch = epochNow();
      // false = per-user auto-start (Scheduled Task on Windows). Machine-wide
      // SCM installs are the MeshHarbor Setup installer's job, not the desktop's.
      try {
        await invoke('cmd_service_install', { asService: false });
        if (!isSignedInForSettings() || epoch !== epochNow()) return;
        showResult(t('st.service.installed', null, 'Auto-start installed.'), false);
        void refreshStatus();
      } catch (e) {
        if (!isSignedInForSettings() || epoch !== epochNow()) return;
        showResult(formatErr(e, 'service_install'), true);
      }
    });

    const svcUninstallBtn = $('btn-service-uninstall');
    if (svcUninstallBtn) svcUninstallBtn.addEventListener('click', async () => {
      if (!isSignedInForSettings()) return;
      const epoch = epochNow();
      try {
        await invoke('cmd_service_uninstall', { asService: false });
        if (!isSignedInForSettings() || epoch !== epochNow()) return;
        showResult(t('st.service.removed', null, 'Auto-start removed.'), false);
        void refreshStatus();
      } catch (e) {
        if (!isSignedInForSettings() || epoch !== epochNow()) return;
        showResult(formatErr(e, 'service_uninstall'), true);
      }
    });

    const openLogsBtn = $('btn-open-logs');
    if (openLogsBtn) openLogsBtn.addEventListener('click', async () => {
      const epoch = epochNow();
      try {
        await invoke('cmd_open_log_dir');
      } catch (e) {
        if (epoch !== epochNow()) return;
        showResult(formatErr(e, 'open_log_dir'), true);
      }
    });

    const openCfgBtn = $('btn-open-config');
    if (openCfgBtn) openCfgBtn.addEventListener('click', async () => {
      const epoch = epochNow();
      try {
        await invoke('cmd_open_config_dir');
      } catch (e) {
        if (epoch !== epochNow()) return;
        showResult(formatErr(e, 'open_config_dir'), true);
      }
    });

    // FR-84 D3 — "Apply now" lives in the restart bar, which shows itself
    // only while a saved change waits for a restart.
    mountApplyNow();

    // FR-84 D2 — the configuration search box (shown once a daemon with
    // grouped entries has answered).
    const search = $('cfg-search');
    if (search) {
      search.addEventListener('input', applySearch);
      search.addEventListener('keydown', (ev) => {
        if (ev.key === 'Escape') { search.value = ''; applySearch(); }
      });
    }

    // S2 — log viewer wiring.
    const logRefreshBtn = $('btn-log-refresh');
    if (logRefreshBtn) logRefreshBtn.addEventListener('click', () => void refreshLog());
    const logSource = $('log-source');
    if (logSource) logSource.addEventListener('change', () => void refreshLog());
    const logFilter = $('log-filter');
    if (logFilter) logFilter.addEventListener('change', () => void refreshLog());
    const logFollow = $('log-follow');
    if (logFollow) logFollow.addEventListener('change', (ev) => {
      setLogFollow(ev.target.checked);
      if (ev.target.checked) void refreshLog();
    });

    // P1-12: invalidate cached Settings entries when daemon config changes
    // (reconnect, push event, or another view such as Recordings updating `record_dir`)
    // and reconcile immediately if visible while preserving unsaved drafts.
    function markConfigStale() {
      cfgDirty = true;
      if (!isDocHidden() && isSignedInForSettings() && isOnSettingsView()) {
        void loadCfg(true);
      }
    }
    document.addEventListener('meshharbor:daemon-events', (ev) => {
      const detail = ev && ev.detail;
      if (detail && (detail.config || detail.reconnected)) {
        markConfigStale();
      }
    });
    document.addEventListener('meshharbor:config-changed', () => {
      markConfigStale();
    });

    // Suspend logTimer on hide WITHOUT clearing the user's log-follow preference;
    // resume automatically when the window becomes visible again, and reconcile
    // stale Settings config on warm-restore while preserving unsaved drafts.
    document.addEventListener('visibilitychange', () => {
      if (isDocHidden()) {
        stopLogTimer();
      } else if (isSignedInForSettings() && isOnSettingsView()) {
        if (cfgDirty) void loadCfg(true);
        if (logFollowWanted) {
          syncLogTimer();
          void refreshLog();
        }
      }
    });

    document.addEventListener('meshharbor:lang', () => {
      if (lastStatus) paintStatus(lastStatus);
      paintRestartBar();
      paintAppearanceButtons();
      const applyBtn = $('btn-apply-now');
      if (applyBtn) {
        applyBtn.textContent = t('st.restart.applyNow', null, 'Apply now');
        applyBtn.title = t('st.restart.applyNowTip', null, 'Restart the device service so the saved changes take effect');
      }
      if (cfgLoaded && lastEntries) renderCfg(lastEntries);
    });
  });
})();
