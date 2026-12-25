// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
/*
 * Dedicated Clash Verge Rev Profiles Tab + YAML/Overrides Modal Editor +
 * One-Time Opt-In Legacy Migration for MeshHarbor Desktop VPN.
 *
 * Source of truth: authoritative daemon state via `cmd_vpn_subscriptions_*`
 * and `cmd_vpn_profile_doc_*`. NEVER fakes activation or refresh in localStorage.
 */
(function (root) {
  'use strict';

  const LEGACY_SUB_PROFILES_KEY = 'mh_vpn_sub_profiles';
  const LEGACY_MIGRATION_DISMISSED_KEY = 'mh_vpn_sub_profiles_migration_done';
  const GLOBAL_OVERRIDES_PROFILE_ID = '__global__';
  const INTERVAL_PRESETS = [
    { secs: 0, i18nKey: 'vpn.profiles.intervalManual', fallback: 'Manual' },
    { secs: 3600, i18nKey: 'vpn.profiles.interval1h', fallback: 'Every 1 hour' },
    { secs: 21600, i18nKey: 'vpn.profiles.interval6h', fallback: 'Every 6 hours' },
    { secs: 43200, i18nKey: 'vpn.profiles.interval12h', fallback: 'Every 12 hours' },
    { secs: 86400, i18nKey: 'vpn.profiles.interval24h', fallback: 'Every 24 hours' },
  ];

  function readLegacyLocalStorageProfiles(validateUrl) {
    try {
      if (typeof localStorage === 'undefined' || !localStorage) return [];
      if (localStorage.getItem(LEGACY_MIGRATION_DISMISSED_KEY) === '1') return [];
      const raw = localStorage.getItem(LEGACY_SUB_PROFILES_KEY);
      if (!raw) return [];
      const parsed = JSON.parse(raw);
      const list = Array.isArray(parsed && parsed.profiles) ? parsed.profiles : [];
      const out = [];
      const seen = new Set();
      for (const item of list) {
        if (!item || typeof item !== 'object') continue;
        const url = typeof validateUrl === 'function' ? validateUrl(item.url) : String(item.url || '').trim();
        if (!url || seen.has(url)) continue;
        seen.add(url);
        const name = String(item.name || '').trim() || 'External';
        out.push({
          id: String(item.id || '').trim() || null,
          name: name.slice(0, 64),
          url,
          enabled: item.enabled !== false,
        });
      }
      return out;
    } catch (_) {
      return [];
    }
  }

  function clearLegacyLocalStorageProfiles(removeLegacyData) {
    try {
      if (typeof localStorage === 'undefined' || !localStorage) return;
      localStorage.setItem(LEGACY_MIGRATION_DISMISSED_KEY, '1');
      if (removeLegacyData) {
        localStorage.removeItem(LEGACY_SUB_PROFILES_KEY);
      }
    } catch (_) {
      /* ignore */
    }
  }

  function formatUpdateIntervalLabel(secs, t) {
    const n = Math.max(0, Number(secs || 0) || 0);
    if (!n) return t('vpn.profiles.intervalManual', null, 'Manual');
    const hours = Math.round(n / 3600);
    if (hours >= 24 && hours % 24 === 0) {
      const days = Math.round(hours / 24);
      return t('vpn.profiles.intervalDays', { days }, 'Every ' + days + 'd');
    }
    if (hours >= 1) {
      return t('vpn.profiles.intervalHours', { hours }, 'Every ' + hours + 'h');
    }
    const mins = Math.max(1, Math.round(n / 60));
    return t('vpn.profiles.intervalMins', { mins }, 'Every ' + mins + 'm');
  }

  function formatTimestampShort(ms) {
    if (!ms || !Number.isFinite(Number(ms))) return '—';
    try {
      return new Date(Number(ms)).toISOString().slice(0, 16).replace('T', ' ');
    } catch (_) {
      return '—';
    }
  }

  function createProfilesController(deps) {
    const $ = deps.$;
    const t = deps.t;
    const api = deps.api;
    const st = deps.st;
    const parseErr = deps.parseErr;
    const formatTrafficBytes = deps.formatTrafficBytes;
    const validateSubscriptionProfileUrl = deps.validateSubscriptionProfileUrl;
    const extractSubscriptionSummary = deps.extractSubscriptionSummary;
    const isPersonalReady = deps.isPersonalReady;
    const isSessionStillValid = deps.isSessionStillValid;
    const currentAuthEpoch = deps.currentAuthEpoch;
    const setActionError = deps.setActionError;
    const setNotice = deps.setNotice;
    const copySubscriptionUrl = deps.copySubscriptionUrl;
    const onProfilesChanged = deps.onProfilesChanged;
    const onSwitchTab = deps.onSwitchTab;

    const pState = {
      loaded: false,
      loading: false,
      unavailable: false,
      unavailableReason: null,
      view: {
        active_profile_id: 'auto',
        applied_profile_name: '',
        applied_revision: 0,
        prefs_revision: 0,
        auto_profile: null,
        custom_profiles: [],
        last_error: null,
      },
      busyById: Object.create(null),
      importMode: null, // null | 'url' | 'local'
      migrationCandidates: [],
      migrating: false,
      editor: {
        open: false,
        profileId: null,
        profileName: '',
        tab: 'raw', // 'raw' | 'override' | 'preview'
        loading: false,
        saving: false,
        editable: true,
        rawYaml: '',
        overrideYaml: '',
        compiledPreviewYaml: '',
        error: null,
      },
      fetchSeq: 0,
      editorSeq: 0,
    };

    function refreshLegacyCandidates() {
      pState.migrationCandidates = readLegacyLocalStorageProfiles(validateSubscriptionProfileUrl);
    }

    function resolveActiveProfileMeta() {
      const view = pState.view;
      const ls = st.localStatus;
      const activeId = (view && view.active_profile_id) || (ls && ls.active_subscription_id) || 'auto';
      if (activeId === 'auto') {
        const autoP = view && view.auto_profile;
        const summary = extractSubscriptionSummary(st.topology);
        const nodeCount = autoP && autoP.node_count > 0
          ? autoP.node_count
          : (ls && ls.subscription_node_count > 0 ? ls.subscription_node_count : summary.cellCount);
        return {
          id: 'auto',
          isAuto: true,
          name: (autoP && autoP.label) || t('vpn.profiles.autoTitle', null, 'MeshHarbor · Automatically Assigned'),
          nodeCount,
          revision: (view && view.applied_revision) || (autoP && autoP.revision) || (ls && ls.subscription_revision) || 0,
          lastError: (autoP && autoP.last_error) || (view && view.last_error) || (ls && ls.subscription_last_error) || null,
        };
      }
      const hit = (view && Array.isArray(view.custom_profiles))
        ? view.custom_profiles.find((p) => p.id === activeId)
        : null;
      return {
        id: activeId,
        isAuto: false,
        name: (hit && hit.name) || (view && view.applied_profile_name) || (ls && ls.active_profile_name) || activeId,
        nodeCount: hit ? hit.node_count : (ls ? ls.subscription_node_count || 0 : 0),
        revision: (view && view.applied_revision) || (ls && ls.subscription_revision) || 0,
        lastError: (hit && hit.last_error) || (view && view.last_error) || (ls && ls.subscription_last_error) || null,
      };
    }

    function renderHomeActiveProfileStrip() {
      const card = $('vpn-home-active-profile');
      if (!card) return;
      const meta = resolveActiveProfileMeta();
      const nameEl = $('vpn-home-profile-name');
      const metaEl = $('vpn-home-profile-meta');
      const errEl = $('vpn-home-profile-err');
      if (nameEl) nameEl.textContent = meta.name;
      if (metaEl) {
        const parts = [];
        parts.push(t('vpn.profiles.nodesCount', { count: meta.nodeCount }, meta.nodeCount + ' nodes'));
        if (meta.revision > 0) {
          parts.push('rev ' + meta.revision);
        }
        metaEl.textContent = parts.join(' · ');
      }
      if (errEl) {
        errEl.hidden = !meta.lastError;
        errEl.textContent = meta.lastError || '';
      }
    }

    async function loadList(opts) {
      if (!isPersonalReady()) return null;
      const seq = ++pState.fetchSeq;
      const epoch = currentAuthEpoch();
      pState.loading = true;
      refreshLegacyCandidates();
      if (!(opts && opts.silent) && st.tab === 'profiles') render();
      try {
        const view = await api.subscriptionsList();
        if (seq !== pState.fetchSeq || !isSessionStillValid(epoch)) return null;
        pState.view = view;
        pState.loaded = true;
        pState.unavailable = false;
        pState.unavailableReason = null;
        if (st.tab === 'profiles') render();
        if (st.tab === 'home') renderHomeActiveProfileStrip();
        return view;
      } catch (err) {
        if (seq !== pState.fetchSeq || !isSessionStillValid(epoch)) return null;
        const msg = parseErr(err);
        pState.unavailable = true;
        pState.unavailableReason = msg;
        if (!(opts && opts.silent)) {
          setActionError(t('vpn.profiles.errLoad', { err: msg }, 'Failed to load profiles: ' + msg));
        }
        if (st.tab === 'profiles') render();
        return null;
      } finally {
        if (seq === pState.fetchSeq) {
          pState.loading = false;
          if (st.tab === 'profiles') render();
        }
      }
    }

    async function selectProfile(profileId) {
      const targetId = String(profileId || 'auto').trim() || 'auto';
      if (!isPersonalReady() || pState.busyById[targetId]) return false;
      const epoch = currentAuthEpoch();
      pState.busyById[targetId] = 'select';
      setActionError(null);
      setNotice(null);
      if (st.tab === 'profiles') render();
      try {
        const nextView = await api.subscriptionSelect(targetId);
        if (!isSessionStillValid(epoch)) return false;
        pState.view = nextView;
        pState.loaded = true;
        pState.unavailable = false;
        const confirmed = nextView.active_profile_id === targetId;
        if (!confirmed || nextView.last_error) {
          const reason = nextView.last_error || t('vpn.profiles.errActivateUnconfirmed', null, 'Daemon did not confirm activation of this profile.');
          setActionError(reason);
          if (st.tab === 'profiles') render();
          return false;
        }
        const meta = resolveActiveProfileMeta();
        setNotice(t('vpn.subs.switchedNotice', { name: meta.name }, 'Switched active profile to "' + meta.name + '".'));
        if (typeof onProfilesChanged === 'function') void onProfilesChanged();
        if (st.tab === 'profiles') render();
        renderHomeActiveProfileStrip();
        return true;
      } catch (err) {
        if (!isSessionStillValid(epoch)) return false;
        setActionError(t('vpn.profiles.errActivate', { err: parseErr(err) }, 'Profile activation failed: ' + parseErr(err)));
        return false;
      } finally {
        delete pState.busyById[targetId];
        if (st.tab === 'profiles') render();
      }
    }

    async function syncProfile(profileId) {
      const targetId = String(profileId || 'auto').trim() || 'auto';
      if (!isPersonalReady() || pState.busyById[targetId]) return false;
      const epoch = currentAuthEpoch();
      pState.busyById[targetId] = 'sync';
      setActionError(null);
      setNotice(null);
      if (st.tab === 'profiles') render();
      try {
        const nextView = await api.subscriptionSync(targetId);
        if (!isSessionStillValid(epoch)) return false;
        pState.view = nextView;
        pState.loaded = true;
        pState.unavailable = false;
        const prof = targetId === 'auto'
          ? nextView.auto_profile
          : nextView.custom_profiles.find((p) => p.id === targetId);
        const syncErr = (prof && prof.last_error) || nextView.last_error || null;
        if (syncErr) {
          setActionError(t('vpn.profiles.errSync', { err: syncErr }, 'Profile refresh error: ' + syncErr));
          return false;
        }
        const name = targetId === 'auto'
          ? t('vpn.profiles.autoTitle', null, 'MeshHarbor · Automatically Assigned')
          : ((prof && prof.name) || targetId);
        setNotice(t('vpn.subs.refreshedNotice', { name }, 'Subscription "' + name + '" refreshed.'));
        if (typeof onProfilesChanged === 'function') void onProfilesChanged();
        if (st.tab === 'profiles') render();
        renderHomeActiveProfileStrip();
        return true;
      } catch (err) {
        if (!isSessionStillValid(epoch)) return false;
        setActionError(t('vpn.profiles.errSync', { err: parseErr(err) }, 'Profile refresh error: ' + parseErr(err)));
        return false;
      } finally {
        delete pState.busyById[targetId];
        if (st.tab === 'profiles') render();
      }
    }

    async function importUrlProfile(explicitName, explicitUrl, explicitIntervalSecs) {
      if (!isPersonalReady()) return false;
      const nameEl = $('vpn-profiles-url-name');
      const urlEl = $('vpn-profiles-url-input');
      const intEl = $('vpn-profiles-url-interval');
      const rawUrl = explicitUrl !== undefined ? explicitUrl : (urlEl ? urlEl.value : '');
      const validUrl = validateSubscriptionProfileUrl(rawUrl);
      if (!validUrl) {
        setActionError(t('vpn.subs.invalidUrl', null, 'Enter a valid HTTP or HTTPS subscription URL.'));
        return false;
      }
      let name = String(explicitName !== undefined ? explicitName : (nameEl ? nameEl.value : '')).trim();
      if (!name) {
        try { name = new URL(validUrl).hostname; } catch (_) { name = 'External'; }
      }
      const intervalSecs = explicitIntervalSecs !== undefined
        ? Number(explicitIntervalSecs) || 0
        : (intEl ? Number(intEl.value) || 0 : 21600);

      const epoch = currentAuthEpoch();
      pState.busyById.__import__ = 'upsert';
      setActionError(null);
      setNotice(null);
      if (st.tab === 'profiles') render();
      try {
        const nextView = await api.subscriptionUpsert({
          id: null,
          name: name.slice(0, 64),
          url: validUrl,
          enabled: true,
          autoUpdateIntervalSecs: intervalSecs,
          localYaml: null,
          overrideYaml: null,
        });
        if (!isSessionStillValid(epoch)) return false;
        pState.view = nextView;
        pState.loaded = true;
        pState.importMode = null;
        if (nameEl) nameEl.value = '';
        if (urlEl) urlEl.value = '';
        setNotice(t('vpn.subs.importedNotice', { name }, 'Subscription profile "' + name + '" added.'));
        if (typeof onProfilesChanged === 'function') void onProfilesChanged();
        if (st.tab === 'profiles') render();
        return true;
      } catch (err) {
        if (!isSessionStillValid(epoch)) return false;
        setActionError(t('vpn.profiles.errImport', { err: parseErr(err) }, 'Profile import failed: ' + parseErr(err)));
        return false;
      } finally {
        delete pState.busyById.__import__;
        if (st.tab === 'profiles') render();
      }
    }

    async function importLocalYamlProfile(explicitName, explicitYaml) {
      if (!isPersonalReady()) return false;
      const nameEl = $('vpn-profiles-local-name');
      const yamlEl = $('vpn-profiles-local-yaml');
      const name = String(explicitName !== undefined ? explicitName : (nameEl ? nameEl.value : '')).trim();
      const yaml = String(explicitYaml !== undefined ? explicitYaml : (yamlEl ? yamlEl.value : ''));
      if (!name) {
        setActionError(t('vpn.profiles.errLocalNameRequired', null, 'Enter a name for the local YAML profile.'));
        return false;
      }
      if (!yaml.trim()) {
        setActionError(t('vpn.profiles.errLocalYamlRequired', null, 'Paste or import non-empty YAML configuration content.'));
        return false;
      }
      const epoch = currentAuthEpoch();
      pState.busyById.__import__ = 'upsert';
      setActionError(null);
      setNotice(null);
      if (st.tab === 'profiles') render();
      try {
        const nextView = await api.subscriptionUpsert({
          id: null,
          name: name.slice(0, 64),
          url: null,
          enabled: true,
          autoUpdateIntervalSecs: 0,
          localYaml: yaml,
          overrideYaml: null,
        });
        if (!isSessionStillValid(epoch)) return false;
        pState.view = nextView;
        pState.loaded = true;
        pState.importMode = null;
        if (nameEl) nameEl.value = '';
        if (yamlEl) yamlEl.value = '';
        setNotice(t('vpn.profiles.localCreatedNotice', { name }, 'Local YAML profile "' + name + '" saved.'));
        if (typeof onProfilesChanged === 'function') void onProfilesChanged();
        if (st.tab === 'profiles') render();
        return true;
      } catch (err) {
        if (!isSessionStillValid(epoch)) return false;
        setActionError(t('vpn.profiles.errImport', { err: parseErr(err) }, 'Profile import failed: ' + parseErr(err)));
        return false;
      } finally {
        delete pState.busyById.__import__;
        if (st.tab === 'profiles') render();
      }
    }

    async function toggleCustomProfileEnabled(profileId) {
      const target = pState.view.custom_profiles.find((p) => p.id === profileId);
      if (!target || !isPersonalReady() || pState.busyById[profileId]) return false;
      const epoch = currentAuthEpoch();
      pState.busyById[profileId] = 'toggle';
      setActionError(null);
      if (st.tab === 'profiles') render();
      try {
        const nextView = await api.subscriptionUpsert({
          id: target.id,
          name: target.name,
          url: target.url || null,
          enabled: !target.enabled,
          autoUpdateIntervalSecs: target.auto_update_interval_secs,
          localYaml: null,
          overrideYaml: null,
        });
        if (!isSessionStillValid(epoch)) return false;
        pState.view = nextView;
        if (typeof onProfilesChanged === 'function') void onProfilesChanged();
        if (st.tab === 'profiles') render();
        renderHomeActiveProfileStrip();
        return true;
      } catch (err) {
        if (!isSessionStillValid(epoch)) return false;
        setActionError(t('vpn.profiles.errUpdate', { err: parseErr(err) }, 'Failed to update profile: ' + parseErr(err)));
        return false;
      } finally {
        delete pState.busyById[profileId];
        if (st.tab === 'profiles') render();
      }
    }

    async function removeCustomProfile(profileId) {
      const target = pState.view.custom_profiles.find((p) => p.id === profileId);
      if (!target || !isPersonalReady() || pState.busyById[profileId]) return false;
      const epoch = currentAuthEpoch();
      pState.busyById[profileId] = 'remove';
      setActionError(null);
      setNotice(null);
      if (st.tab === 'profiles') render();
      try {
        const nextView = await api.subscriptionRemove(profileId);
        if (!isSessionStillValid(epoch)) return false;
        pState.view = nextView;
        setNotice(t('vpn.subs.removedNotice', { name: target.name }, 'Removed subscription "' + target.name + '".'));
        if (typeof onProfilesChanged === 'function') void onProfilesChanged();
        if (st.tab === 'profiles') render();
        renderHomeActiveProfileStrip();
        return true;
      } catch (err) {
        if (!isSessionStillValid(epoch)) return false;
        setActionError(t('vpn.profiles.errRemove', { err: parseErr(err) }, 'Failed to remove profile: ' + parseErr(err)));
        return false;
      } finally {
        delete pState.busyById[profileId];
        if (st.tab === 'profiles') render();
      }
    }

    // ── Legacy Opt-In Migration ─────────────────────────────────────
    async function migrateLegacyProfiles() {
      if (!isPersonalReady() || pState.migrating || !pState.migrationCandidates.length) return false;
      const epoch = currentAuthEpoch();
      pState.migrating = true;
      setActionError(null);
      setNotice(null);
      if (st.tab === 'profiles') render();
      let importedCount = 0;
      const failed = [];
      try {
        for (const item of pState.migrationCandidates) {
          try {
            const nextView = await api.subscriptionUpsert({
              id: null,
              name: item.name,
              url: item.url,
              enabled: item.enabled,
              autoUpdateIntervalSecs: 21600,
              localYaml: null,
              overrideYaml: null,
            });
            if (!isSessionStillValid(epoch)) return false;
            pState.view = nextView;
            importedCount += 1;
          } catch (err) {
            failed.push(item.name + ': ' + parseErr(err));
          }
        }
        if (failed.length === 0) {
          clearLegacyLocalStorageProfiles(true);
          pState.migrationCandidates = [];
          setNotice(
            t(
              'vpn.profiles.migratedNotice',
              { count: importedCount },
              'Imported ' + importedCount + ' legacy profile(s) to daemon.',
            ),
          );
          if (typeof onProfilesChanged === 'function') void onProfilesChanged();
          return true;
        }
        setActionError(
          t(
            'vpn.profiles.migratePartialErr',
            { ok: importedCount, err: failed.join('; ') },
            'Imported ' + importedCount + ' profile(s); failed: ' + failed.join('; '),
          ),
        );
        return false;
      } finally {
        pState.migrating = false;
        if (st.tab === 'profiles') render();
      }
    }

    function dismissLegacyMigration() {
      clearLegacyLocalStorageProfiles(false);
      pState.migrationCandidates = [];
      if (st.tab === 'profiles') render();
    }

    // ── YAML & Overrides Modal Editor ───────────────────────────────
    async function openEditor(profileId, profileName, initialTab) {
      if (!isPersonalReady()) return false;
      const seq = ++pState.editorSeq;
      const epoch = currentAuthEpoch();
      const targetId = String(profileId || 'auto');
      const isGlobal = targetId === GLOBAL_OVERRIDES_PROFILE_ID;
      pState.editor.open = true;
      pState.editor.profileId = targetId;
      pState.editor.profileName = String(
        profileName || (isGlobal ? t('vpn.profiles.globalOverridesTitle', null, 'Global Overrides') : targetId),
      );
      pState.editor.tab = isGlobal
        ? (initialTab === 'preview' ? 'preview' : 'override')
        : (initialTab === 'override' || initialTab === 'preview' ? initialTab : 'raw');
      pState.editor.loading = true;
      pState.editor.loaded = false;
      pState.editor.saving = false;
      pState.editor.error = null;
      pState.editor.rawYaml = '';
      pState.editor.overrideYaml = '';
      pState.editor.compiledPreviewYaml = '';
      pState.editor.editable = !isGlobal && targetId !== 'auto';
      renderEditorModal();
      try {
        const doc = await api.profileDocGet(pState.editor.profileId);
        if (seq !== pState.editorSeq || !isSessionStillValid(epoch)) return false;
        pState.editor.rawYaml = doc.raw_yaml;
        pState.editor.overrideYaml = doc.override_yaml;
        pState.editor.compiledPreviewYaml = doc.compiled_preview_yaml;
        pState.editor.editable = isGlobal ? false : doc.editable;
        pState.editor.error = doc.error;
        // `doc.error` may contain historical feed sync metadata (`last_error`) even when
        // the document itself loaded cleanly; only IPC/load failures leave `loaded = false`.
        pState.editor.loaded = Boolean(doc && typeof doc === 'object');
        if (isGlobal && pState.editor.tab === 'raw') {
          pState.editor.tab = 'override';
        } else if (!doc.editable && pState.editor.tab === 'raw' && initialTab !== 'raw') {
          pState.editor.tab = 'override';
        }
        return true;
      } catch (err) {
        if (seq !== pState.editorSeq || !isSessionStillValid(epoch)) return false;
        pState.editor.loaded = false;
        pState.editor.error = parseErr(err);
        return false;
      } finally {
        if (seq === pState.editorSeq) {
          pState.editor.loading = false;
          renderEditorModal();
        }
      }
    }

    function closeEditor() {
      pState.editorSeq += 1;
      pState.editor.open = false;
      pState.editor.loading = false;
      pState.editor.loaded = false;
      pState.editor.saving = false;
      pState.editor.error = null;
      renderEditorModal();
    }

    function setEditorTab(tab) {
      const isGlobal = pState.editor.profileId === GLOBAL_OVERRIDES_PROFILE_ID;
      let next = tab === 'override' || tab === 'preview' ? tab : 'raw';
      if (isGlobal && next === 'raw') next = 'override';
      pState.editor.tab = next;
      renderEditorModal();
    }

    async function saveEditor() {
      if (!pState.editor.open || pState.editor.saving || pState.editor.loading || !pState.editor.loaded) return false;
      const epoch = currentAuthEpoch();
      const saveSeq = pState.editorSeq;
      const saveId = pState.editor.profileId;
      const saveName = pState.editor.profileName;
      const saveEditable = pState.editor.editable;
      const rawEl = $('vpn-profile-editor-raw');
      const ovrEl = $('vpn-profile-editor-override');
      if (rawEl && saveEditable) pState.editor.rawYaml = rawEl.value;
      if (ovrEl) pState.editor.overrideYaml = ovrEl.value;
      const submitRaw = saveEditable ? pState.editor.rawYaml : null;
      const submitOverride = pState.editor.overrideYaml;

      pState.editor.saving = true;
      pState.editor.error = null;
      renderEditorModal();
      try {
        const res = await api.profileDocSave({
          profileId: saveId,
          rawYaml: submitRaw,
          overrideYaml: submitOverride,
        });
        if (!isSessionStillValid(epoch)) return false;
        if (saveSeq !== pState.editorSeq) {
          if (res && res.ok && !res.error) {
            await loadList({ silent: true });
            if (typeof onProfilesChanged === 'function') void onProfilesChanged();
          }
          return false;
        }
        if (!res.ok || res.error) {
          pState.editor.error = res.error || t('vpn.profiles.editorSaveErr', null, 'Validation failed — profile was not modified.');
          return false;
        }
        closeEditor();
        setNotice(
          res.applied
            ? t('vpn.profiles.editorSavedApplied', { name: saveName }, 'Saved and applied "' + saveName + '".')
            : t('vpn.profiles.editorSaved', { name: saveName }, 'Saved profile "' + saveName + '".'),
        );
        await loadList({ silent: true });
        if (typeof onProfilesChanged === 'function') void onProfilesChanged();
        return true;
      } catch (err) {
        if (!isSessionStillValid(epoch) || saveSeq !== pState.editorSeq) return false;
        pState.editor.error = parseErr(err);
        return false;
      } finally {
        if (saveSeq === pState.editorSeq) {
          pState.editor.saving = false;
          if (pState.editor.open) renderEditorModal();
        }
      }
    }

    function renderEditorModal() {
      const modal = $('vpn-profile-editor-modal');
      if (!modal) return;
      modal.hidden = !pState.editor.open;
      if (!pState.editor.open) return;

      const isGlobal = pState.editor.profileId === GLOBAL_OVERRIDES_PROFILE_ID;
      if (isGlobal && pState.editor.tab === 'raw') {
        pState.editor.tab = 'override';
      }

      const titleEl = $('vpn-profile-editor-title');
      if (titleEl) titleEl.textContent = pState.editor.profileName || pState.editor.profileId || '';

      const errBox = $('vpn-profile-editor-error');
      const errMsg = $('vpn-profile-editor-error-msg');
      if (errMsg) errMsg.textContent = pState.editor.error || '';
      if (errBox) errBox.hidden = !pState.editor.error;

      document.querySelectorAll('#vpn-profile-editor-tabs .vpn-seg-btn').forEach((btn) => {
        const hideRaw = isGlobal && btn.dataset.vpnEditorTab === 'raw';
        btn.hidden = hideRaw;
        const active = !hideRaw && btn.dataset.vpnEditorTab === pState.editor.tab;
        btn.classList.toggle('active', active);
        btn.setAttribute('aria-selected', active ? 'true' : 'false');
      });

      const rawEl = $('vpn-profile-editor-raw');
      const ovrEl = $('vpn-profile-editor-override');
      const prevEl = $('vpn-profile-editor-preview');
      const roHint = $('vpn-profile-editor-ro-hint');
      const globalHint = $('vpn-profile-editor-global-hint');

      if (rawEl) {
        rawEl.hidden = isGlobal || pState.editor.tab !== 'raw';
        rawEl.readOnly = isGlobal || !pState.editor.editable || pState.editor.loading;
        if (typeof document === 'undefined' || document.activeElement !== rawEl) {
          rawEl.value = pState.editor.loading ? t('vpn.state.loading', null, 'Loading…') : pState.editor.rawYaml;
        }
      }
      if (ovrEl) {
        ovrEl.hidden = pState.editor.tab !== 'override';
        ovrEl.readOnly = pState.editor.loading;
        if (typeof document === 'undefined' || document.activeElement !== ovrEl) {
          ovrEl.value = pState.editor.loading ? t('vpn.state.loading', null, 'Loading…') : pState.editor.overrideYaml;
        }
      }
      if (prevEl) {
        prevEl.hidden = pState.editor.tab !== 'preview';
        prevEl.readOnly = true;
        prevEl.value = pState.editor.loading ? t('vpn.state.loading', null, 'Loading…') : pState.editor.compiledPreviewYaml;
      }
      if (roHint) {
        roHint.hidden = isGlobal || !(pState.editor.tab === 'raw' && !pState.editor.editable);
      }
      if (globalHint) {
        globalHint.hidden = !isGlobal;
      }

      const saveBtn = $('vpn-profile-editor-save');
      if (saveBtn) {
        saveBtn.disabled = pState.editor.loading || pState.editor.saving || !pState.editor.loaded;
        saveBtn.textContent = pState.editor.saving
          ? t('vpn.profiles.editorSaving', null, 'Validating & Saving…')
          : t('common.save', null, 'Save');
      }
    }

    function subFormatLabel(fmt) {
      if (fmt === 'shadowrocket') return t('vpn.subs.fmtShadowrocket', null, 'Shadowrocket');
      if (fmt === 'v2ray') return t('vpn.subs.fmtV2ray', null, 'V2Ray');
      if (fmt === 'singbox') return t('vpn.subs.fmtSingbox', null, 'sing-box');
      return t('vpn.subs.fmtClash', null, 'Clash');
    }

    function render() {
      const view = pState.view;
      const activeId = view.active_profile_id || 'auto';
      const isAutoActive = activeId === 'auto';
      const summary = extractSubscriptionSummary(st.topology);
      const autoP = view.auto_profile;

      // 1. Legacy migration banner (opt-in only!)
      const migBanner = $('vpn-profiles-migration-banner');
      const migDesc = $('vpn-profiles-migration-desc');
      const migBtn = $('vpn-btn-profiles-migrate');
      if (migBanner) {
        migBanner.hidden = pState.migrationCandidates.length === 0;
        if (migDesc && pState.migrationCandidates.length > 0) {
          migDesc.textContent = t(
            'vpn.profiles.migrationDesc',
            { count: pState.migrationCandidates.length },
            'Found ' + pState.migrationCandidates.length + ' legacy browser-stored subscription(s). Import them into the MeshHarbor daemon so they synchronize and activate reliably?',
          );
        }
        if (migBtn) {
          migBtn.disabled = pState.migrating;
          migBtn.textContent = pState.migrating
            ? t('vpn.profiles.migrating', null, 'Importing…')
            : t('vpn.profiles.migrateBtn', null, 'Import to Daemon');
        }
      }

      // 2. Import forms visibility
      const urlBar = $('vpn-profiles-import-url-bar');
      const localBar = $('vpn-profiles-import-local-bar');
      if (urlBar) urlBar.hidden = pState.importMode !== 'url';
      if (localBar) localBar.hidden = pState.importMode !== 'local';

      // 3. Pinned MeshHarbor Auto Profile card
      const autoCard = $('vpn-profiles-auto-card');
      if (autoCard) autoCard.classList.toggle('is-active', isAutoActive);

      const activeBadge = $('vpn-profiles-active-chip');
      if (activeBadge) {
        const meta = resolveActiveProfileMeta();
        activeBadge.textContent = meta.name;
        activeBadge.className = 'chip ' + (isAutoActive ? 'chip-muted' : 'chip-ok');
      }

      const statusChip = $('vpn-profiles-auto-status');
      if (statusChip) {
        if (autoP && autoP.allowed === false) {
          statusChip.className = 'chip chip-err';
          statusChip.textContent = autoP.deny_reason || t('vpn.subs.statusSuspended', null, 'Suspended');
        } else if (summary.status === 'suspended') {
          statusChip.className = 'chip chip-err';
          statusChip.textContent = t('vpn.subs.statusSuspended', null, 'Suspended');
        } else if (summary.status === 'expired') {
          statusChip.className = 'chip chip-warn';
          statusChip.textContent = t('vpn.subs.statusExpired', null, 'Expired');
        } else if (summary.status === 'quota_exceeded') {
          statusChip.className = 'chip chip-err';
          statusChip.textContent = t('vpn.subs.statusQuotaExceeded', null, 'Quota Exceeded');
        } else {
          statusChip.className = 'chip chip-ok';
          statusChip.textContent = t('vpn.subs.statusActive', null, 'Active');
        }
      }

      const nodesChip = $('vpn-profiles-auto-nodes');
      if (nodesChip) {
        const count = autoP ? autoP.node_count : summary.cellCount;
        nodesChip.textContent = t('vpn.profiles.nodesCount', { count }, count + ' nodes');
      }

      const revChip = $('vpn-profiles-auto-rev');
      if (revChip) {
        const rev = (autoP && autoP.revision) || view.applied_revision || 0;
        revChip.hidden = !rev;
        revChip.textContent = rev ? 'rev ' + rev : '';
      }

      const autoUseBtn = $('vpn-btn-profiles-use-auto');
      if (autoUseBtn) {
        const busy = Boolean(pState.busyById.auto);
        autoUseBtn.disabled = isAutoActive || busy;
        autoUseBtn.textContent = isAutoActive
          ? t('vpn.subs.activeProfile', null, 'Active')
          : (busy ? t('vpn.profiles.activating', null, 'Activating…') : t('vpn.profiles.activateBtn', null, 'Activate'));
      }

      const autoSyncBtn = $('vpn-btn-profiles-sync-auto');
      if (autoSyncBtn) {
        const busy = Boolean(pState.busyById.auto);
        autoSyncBtn.disabled = busy;
        autoSyncBtn.textContent = busy
          ? t('vpn.profiles.refreshing', null, 'Refreshing…')
          : t('vpn.subs.refreshProfile', null, 'Refresh');
      }

      // Real quota metrics (prefer daemon userinfo when present, fallback to topology usage)
      const ui = autoP && autoP.userinfo ? autoP.userinfo : null;
      const usedBytes = ui ? (ui.upload + ui.download) : summary.usedBytes;
      const quotaBytes = ui && ui.total > 0 ? ui.total : summary.quotaBytes;
      const quotaPct = quotaBytes && quotaBytes > 0
        ? Math.max(0, Math.min(100, Math.round((usedBytes / quotaBytes) * 100)))
        : summary.quotaPct;

      const quotaText = $('vpn-profiles-auto-quota');
      if (quotaText) {
        const usedStr = formatTrafficBytes(usedBytes);
        quotaText.textContent = quotaBytes
          ? usedStr + ' / ' + formatTrafficBytes(quotaBytes) + ' (' + quotaPct + '%)'
          : usedStr + ' / ' + t('vpn.home.quotaUnlimitedShort', null, 'Unlimited');
      }

      const resetEl = $('vpn-profiles-auto-reset');
      if (resetEl) {
        resetEl.textContent = t('vpn.subs.resetDay', { day: summary.resetDay }, 'Resets day ' + summary.resetDay);
      }

      const expEl = $('vpn-profiles-auto-expiry');
      if (expEl) {
        const expMs = (autoP && autoP.expires_at_ms) || summary.expiresAtMs;
        if (expMs) {
          let iso = '';
          try { iso = new Date(expMs).toISOString().slice(0, 10); } catch (_) { iso = ''; }
          expEl.textContent = iso
            ? t('vpn.subs.expiresOn', { date: iso }, 'Expires ' + iso)
            : t('vpn.subs.neverExpires', null, 'No expiry');
        } else {
          expEl.textContent = t('vpn.subs.neverExpires', null, 'No expiry');
        }
      }

      const updatedEl = $('vpn-profiles-auto-updated');
      if (updatedEl) {
        updatedEl.textContent = autoP && autoP.last_synced_ms
          ? t('vpn.profiles.updatedAt', { time: formatTimestampShort(autoP.last_synced_ms) }, 'Updated ' + formatTimestampShort(autoP.last_synced_ms))
          : '';
      }

      const autoErrEl = $('vpn-profiles-auto-error');
      if (autoErrEl) {
        const autoErr = (autoP && autoP.last_error) || null;
        autoErrEl.hidden = !autoErr;
        autoErrEl.textContent = autoErr || '';
      }

      const trackEl = $('vpn-profiles-auto-quota-track');
      const fillEl = $('vpn-profiles-auto-quota-fill');
      if (trackEl) {
        trackEl.hidden = quotaPct === null;
        if (fillEl && quotaPct !== null) {
          fillEl.style.width = quotaPct + '%';
          fillEl.className = 'vpn-quota-fill' + (quotaPct >= 95 ? ' is-full' : quotaPct >= 80 ? ' is-warn' : '');
        }
      }

      const copyBtnIds = {
        clash: 'vpn-btn-sub-copy-clash',
        shadowrocket: 'vpn-btn-sub-copy-shadowrocket',
        v2ray: 'vpn-btn-sub-copy-v2ray',
        singbox: 'vpn-btn-sub-copy-singbox',
      };
      for (const fmt of ['clash', 'shadowrocket', 'v2ray', 'singbox']) {
        const btn = $(copyBtnIds[fmt]);
        if (!btn) continue;
        const url = summary.subUrls[fmt];
        btn.disabled = !url;
        btn.title = url || t('vpn.subs.copyUnavailable', null, 'Subscription link not available yet.');
        btn.textContent = st.subCopiedFmt === fmt
          ? t('vpn.subs.copied', null, 'Copied')
          : subFormatLabel(fmt);
        btn.classList.toggle('is-copied', st.subCopiedFmt === fmt);
      }

      // 4. Custom profiles list (URL + Local YAML)
      const customCountEl = $('vpn-profiles-custom-count');
      if (customCountEl) customCountEl.textContent = String(view.custom_profiles.length);

      const listEl = $('vpn-profiles-custom-list');
      const emptyEl = $('vpn-profiles-custom-empty');
      if (emptyEl) emptyEl.hidden = view.custom_profiles.length > 0;
      if (!listEl) return;
      listEl.replaceChildren();

      for (const item of view.custom_profiles) {
        const isActive = !isAutoActive && activeId === item.id;
        const busy = Boolean(pState.busyById[item.id]);
        const row = document.createElement('div');
        row.className =
          'vpn-profile-card' +
          (isActive ? ' is-active' : '') +
          (item.enabled ? '' : ' is-disabled') +
          (item.last_error ? ' has-error' : '');
        row.dataset.vpnProfileId = item.id;

        const main = document.createElement('div');
        main.className = 'vpn-profile-card-main';

        const titleRow = document.createElement('div');
        titleRow.className = 'vpn-profile-card-title-row';

        const nameEl = document.createElement('strong');
        nameEl.className = 'vpn-profile-card-name';
        nameEl.textContent = item.name;
        titleRow.appendChild(nameEl);

        const kindChip = document.createElement('span');
        kindChip.className = 'chip chip-muted vpn-compact-chip';
        kindChip.textContent = item.is_local
          ? t('vpn.profiles.badgeLocal', null, 'Local YAML')
          : t('vpn.profiles.badgeRemote', null, 'Remote URL');
        titleRow.appendChild(kindChip);

        if (isActive) {
          const activeChip = document.createElement('span');
          activeChip.className = 'chip chip-ok vpn-compact-chip';
          activeChip.textContent = t('vpn.subs.activeProfile', null, 'Active');
          titleRow.appendChild(activeChip);
        }

        const countChip = document.createElement('span');
        countChip.className = 'chip chip-muted mono vpn-compact-chip';
        countChip.textContent = t('vpn.profiles.nodesCount', { count: item.node_count }, item.node_count + ' nodes');
        titleRow.appendChild(countChip);

        main.appendChild(titleRow);

        const metaRow = document.createElement('div');
        metaRow.className = 'vpn-profile-card-meta muted small';
        const metaParts = [];
        if (!item.is_local) {
          metaParts.push(formatUpdateIntervalLabel(item.auto_update_interval_secs, t));
        }
        if (item.last_synced_ms) {
          metaParts.push(
            t('vpn.profiles.updatedAt', { time: formatTimestampShort(item.last_synced_ms) }, 'Updated ' + formatTimestampShort(item.last_synced_ms)),
          );
        }
        if (item.userinfo && item.userinfo.total > 0) {
          const used = item.userinfo.upload + item.userinfo.download;
          metaParts.push(formatTrafficBytes(used) + ' / ' + formatTrafficBytes(item.userinfo.total));
        }
        metaRow.textContent = metaParts.join(' · ') || (item.is_local ? t('vpn.profiles.localMeta', null, 'Stored in local daemon') : '—');
        main.appendChild(metaRow);

        if (item.redacted_url) {
          const urlEl = document.createElement('div');
          urlEl.className = 'vpn-profile-card-url mono';
          urlEl.textContent = item.redacted_url;
          urlEl.title = item.redacted_url;
          main.appendChild(urlEl);
        }

        if (item.last_error) {
          const errLine = document.createElement('div');
          errLine.className = 'vpn-profile-card-error small';
          errLine.textContent = item.last_error;
          main.appendChild(errLine);
        }

        const actions = document.createElement('div');
        actions.className = 'vpn-profile-card-actions';

        // Apple iOS Switch (role="switch", ZERO raw checkbox)
        const toggleBtn = document.createElement('button');
        toggleBtn.type = 'button';
        toggleBtn.className = 'vpn-ios-switch' + (item.enabled ? ' is-checked is-on' : '');
        toggleBtn.setAttribute('role', 'switch');
        toggleBtn.setAttribute('aria-checked', item.enabled ? 'true' : 'false');
        toggleBtn.setAttribute('aria-label', t('vpn.subs.toggleEnabled', null, 'Toggle subscription enabled'));
        toggleBtn.disabled = busy;
        toggleBtn.dataset.vpnProfileToggle = item.id;
        const thumb = document.createElement('span');
        thumb.className = 'vpn-ios-switch-thumb';
        thumb.setAttribute('aria-hidden', 'true');
        toggleBtn.appendChild(thumb);
        toggleBtn.addEventListener('click', () => void toggleCustomProfileEnabled(item.id));

        const useBtn = document.createElement('button');
        useBtn.type = 'button';
        useBtn.className = isActive ? 'secondary sm' : 'primary sm';
        useBtn.disabled = !item.enabled || isActive || busy;
        useBtn.dataset.vpnProfileActivate = item.id;
        useBtn.textContent = isActive
          ? t('vpn.subs.activeProfile', null, 'Active')
          : t('vpn.profiles.activateBtn', null, 'Activate');
        useBtn.addEventListener('click', () => void selectProfile(item.id));

        const editBtn = document.createElement('button');
        editBtn.type = 'button';
        editBtn.className = 'secondary sm';
        editBtn.disabled = busy;
        editBtn.dataset.vpnProfileEdit = item.id;
        editBtn.textContent = t('vpn.profiles.editYamlBtn', null, 'YAML / Overrides');
        editBtn.addEventListener('click', () => void openEditor(item.id, item.name, 'raw'));

        if (!item.is_local) {
          actions.appendChild(toggleBtn);
        }
        actions.append(useBtn, editBtn);

        if (!item.is_local) {
          const refBtn = document.createElement('button');
          refBtn.type = 'button';
          refBtn.className = 'secondary sm';
          refBtn.disabled = busy;
          refBtn.dataset.vpnProfileRefresh = item.id;
          refBtn.textContent = pState.busyById[item.id] === 'sync'
            ? t('vpn.profiles.refreshing', null, 'Refreshing…')
            : t('vpn.subs.refreshProfile', null, 'Refresh');
          refBtn.addEventListener('click', () => void syncProfile(item.id));
          actions.appendChild(refBtn);
        }

        const delBtn = document.createElement('button');
        delBtn.type = 'button';
        delBtn.className = 'ghost sm';
        delBtn.disabled = busy;
        delBtn.dataset.vpnProfileRemove = item.id;
        delBtn.textContent = t('vpn.subs.removeProfile', null, 'Remove');
        delBtn.addEventListener('click', () => void removeCustomProfile(item.id));
        actions.appendChild(delBtn);

        row.append(main, actions);
        listEl.appendChild(row);
      }
    }

    function wire() {
      const goProfilesBtn = $('vpn-btn-go-profiles');
      if (goProfilesBtn && typeof onSwitchTab === 'function') {
        goProfilesBtn.addEventListener('click', () => onSwitchTab('profiles'));
      }

      const openUrlBtn = $('vpn-btn-profiles-import-url');
      if (openUrlBtn) {
        openUrlBtn.addEventListener('click', () => {
          pState.importMode = pState.importMode === 'url' ? null : 'url';
          render();
        });
      }

      const openLocalBtn = $('vpn-btn-profiles-import-local');
      if (openLocalBtn) {
        openLocalBtn.addEventListener('click', () => {
          pState.importMode = pState.importMode === 'local' ? null : 'local';
          render();
        });
      }

      const globalOverridesBtn = $('vpn-btn-profiles-global-overrides');
      if (globalOverridesBtn) {
        globalOverridesBtn.addEventListener('click', () => {
          void openEditor(
            GLOBAL_OVERRIDES_PROFILE_ID,
            t('vpn.profiles.globalOverridesTitle', null, 'Global Overrides'),
            'override',
          );
        });
      }

      const refreshListBtn = $('vpn-btn-profiles-refresh-all');
      if (refreshListBtn) {
        refreshListBtn.addEventListener('click', () => void syncProfile(pState.view.active_profile_id || 'auto'));
      }

      const urlConfirmBtn = $('vpn-profiles-url-confirm');
      if (urlConfirmBtn) urlConfirmBtn.addEventListener('click', () => void importUrlProfile());

      const urlCancelBtn = $('vpn-profiles-url-cancel');
      if (urlCancelBtn) {
        urlCancelBtn.addEventListener('click', () => {
          pState.importMode = null;
          render();
        });
      }

      const urlInput = $('vpn-profiles-url-input');
      if (urlInput) {
        urlInput.addEventListener('keydown', (e) => {
          if (e && e.key === 'Enter') {
            if (typeof e.preventDefault === 'function') e.preventDefault();
            void importUrlProfile();
          }
        });
      }

      const localConfirmBtn = $('vpn-profiles-local-confirm');
      if (localConfirmBtn) localConfirmBtn.addEventListener('click', () => void importLocalYamlProfile());

      const localCancelBtn = $('vpn-profiles-local-cancel');
      if (localCancelBtn) {
        localCancelBtn.addEventListener('click', () => {
          pState.importMode = null;
          render();
        });
      }

      const localFileInput = $('vpn-profiles-local-file');
      if (localFileInput) {
        localFileInput.addEventListener('change', () => {
          const file = localFileInput.files && localFileInput.files[0];
          if (!file) return;
          const nameEl = $('vpn-profiles-local-name');
          if (nameEl && !nameEl.value.trim() && file.name) {
            nameEl.value = file.name.replace(/\.(?:ya?ml|txt)$/i, '');
          }
          if (typeof file.text === 'function') {
            void file.text().then((txt) => {
              const yamlEl = $('vpn-profiles-local-yaml');
              if (yamlEl) yamlEl.value = txt;
            }).catch(() => {});
          } else if (typeof FileReader === 'function') {
            const reader = new FileReader();
            reader.onload = () => {
              const yamlEl = $('vpn-profiles-local-yaml');
              if (yamlEl && typeof reader.result === 'string') yamlEl.value = reader.result;
            };
            reader.readAsText(file);
          }
        });
      }

      const useAutoBtn = $('vpn-btn-profiles-use-auto');
      if (useAutoBtn) useAutoBtn.addEventListener('click', () => void selectProfile('auto'));

      const syncAutoBtn = $('vpn-btn-profiles-sync-auto');
      if (syncAutoBtn) syncAutoBtn.addEventListener('click', () => void syncProfile('auto'));

      const autoOverridesBtn = $('vpn-btn-profiles-auto-overrides');
      if (autoOverridesBtn) {
        autoOverridesBtn.addEventListener('click', () => {
          const autoLabel = (pState.view.auto_profile && pState.view.auto_profile.label) ||
            t('vpn.profiles.autoTitle', null, 'MeshHarbor · Automatically Assigned');
          void openEditor('auto', autoLabel, 'override');
        });
      }

      const migBtn = $('vpn-btn-profiles-migrate');
      if (migBtn) migBtn.addEventListener('click', () => void migrateLegacyProfiles());

      const migDismissBtn = $('vpn-btn-profiles-migrate-dismiss');
      if (migDismissBtn) migDismissBtn.addEventListener('click', () => dismissLegacyMigration());

      for (const [fmt, btnId] of [
        ['clash', 'vpn-btn-sub-copy-clash'],
        ['shadowrocket', 'vpn-btn-sub-copy-shadowrocket'],
        ['v2ray', 'vpn-btn-sub-copy-v2ray'],
        ['singbox', 'vpn-btn-sub-copy-singbox'],
      ]) {
        const btn = $(btnId);
        if (btn) btn.addEventListener('click', () => void copySubscriptionUrl(fmt));
      }

      // Modal Editor wiring
      const modal = $('vpn-profile-editor-modal');
      if (modal) {
        modal.addEventListener('click', (e) => {
          if (e && e.target === modal) closeEditor();
        });
      }
      const edClose = $('vpn-profile-editor-close');
      if (edClose) edClose.addEventListener('click', () => closeEditor());
      const edCancel = $('vpn-profile-editor-cancel');
      if (edCancel) edCancel.addEventListener('click', () => closeEditor());
      const edSave = $('vpn-profile-editor-save');
      if (edSave) edSave.addEventListener('click', () => void saveEditor());

      document.querySelectorAll('#vpn-profile-editor-tabs .vpn-seg-btn').forEach((btn) => {
        btn.addEventListener('click', () => {
          const rawEl = $('vpn-profile-editor-raw');
          const ovrEl = $('vpn-profile-editor-override');
          if (rawEl && pState.editor.editable && pState.editor.tab === 'raw') {
            pState.editor.rawYaml = rawEl.value;
          }
          if (ovrEl && pState.editor.tab === 'override') {
            pState.editor.overrideYaml = ovrEl.value;
          }
          setEditorTab(btn.dataset.vpnEditorTab);
        });
      });

      const rawEl = $('vpn-profile-editor-raw');
      if (rawEl) {
        rawEl.addEventListener('input', () => {
          if (pState.editor.editable) pState.editor.rawYaml = rawEl.value;
        });
      }
      const ovrEl = $('vpn-profile-editor-override');
      if (ovrEl) {
        ovrEl.addEventListener('input', () => {
          pState.editor.overrideYaml = ovrEl.value;
        });
      }
    }

    function reset() {
      pState.fetchSeq += 1;
      pState.editorSeq += 1;
      pState.loaded = false;
      pState.loading = false;
      pState.unavailable = false;
      pState.unavailableReason = null;
      pState.busyById = Object.create(null);
      pState.importMode = null;
      pState.migrating = false;
      pState.view = {
        active_profile_id: 'auto',
        applied_profile_name: '',
        applied_revision: 0,
        prefs_revision: 0,
        auto_profile: null,
        custom_profiles: [],
        last_error: null,
      };
      closeEditor();
    }

    return {
      getState: () => pState,
      wire,
      loadList,
      render,
      renderHomeActiveProfileStrip,
      selectProfile,
      syncProfile,
      importUrlProfile,
      importLocalYamlProfile,
      toggleCustomProfileEnabled,
      removeCustomProfile,
      migrateLegacyProfiles,
      dismissLegacyMigration,
      openEditor,
      closeEditor,
      setEditorTab,
      saveEditor,
      reset,
      isEditorOpen: () => Boolean(pState.editor.open),
    };
  }

  const exported = {
    LEGACY_SUB_PROFILES_KEY,
    LEGACY_MIGRATION_DISMISSED_KEY,
    GLOBAL_OVERRIDES_PROFILE_ID,
    INTERVAL_PRESETS,
    readLegacyLocalStorageProfiles,
    clearLegacyLocalStorageProfiles,
    formatUpdateIntervalLabel,
    createProfilesController,
  };

  if (root && typeof root === 'object') {
    root.MeshHarborVpnModules = root.MeshHarborVpnModules || {};
    root.MeshHarborVpnModules.profiles = exported;
  }
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = exported;
  }
})(typeof window !== 'undefined' ? window : globalThis);
