// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
/*
 * Typed, feature-detected Tauri IPC wrappers for MeshHarbor Desktop VPN.
 *
 * All daemon mutations reflect genuine daemon confirmation or real errors.
 * Fallback to older Tauri commands occurs ONLY when the Tauri bridge reports
 * an unknown/unregistered command — real daemon errors are always surfaced.
 */
(function (root) {
  'use strict';

  function errMessage(err) {
    if (!err) return '';
    if (typeof err === 'string') return err;
    if (typeof err.message === 'string') return err.message;
    try {
      return String(err);
    } catch (_) {
      return '';
    }
  }

  function isUnknownCommandError(err) {
    const msg = errMessage(err).toLowerCase();
    if (!msg) return false;
    return (
      (msg.includes('command') && msg.includes('not found')) ||
      msg.includes('unknown command') ||
      msg.includes('unregistered command') ||
      msg.includes('not implemented in bridge') ||
      msg.includes('unknown variant')
    );
  }

  function redactUrlCredentials(rawUrl) {
    const s = String(rawUrl == null ? '' : rawUrl).trim();
    if (!s) return '';
    try {
      const u = new URL(s);
      if (u.username || u.password) {
        u.username = u.username ? '***' : '';
        u.password = u.password ? '***' : '';
      }
      const sensitiveParamRe = /(?:token|key|secret|pass|pwd|auth|sig|signature|uuid|sub|ticket|credential)/i;
      const params = new URLSearchParams(u.search);
      let mutated = false;
      for (const [k, v] of params.entries()) {
        if (sensitiveParamRe.test(k) && v) {
          const masked = v.length > 6 ? v.slice(0, 3) + '…' + v.slice(-2) : '***';
          params.set(k, masked);
          mutated = true;
        }
      }
      if (mutated) {
        u.search = '?' + params.toString();
      }
      // Also mask long opaque token-like path segments (e.g. /link/<32-char-secret>).
      const segs = u.pathname.split('/');
      let segMutated = false;
      for (let i = 0; i < segs.length; i += 1) {
        const seg = segs[i];
        if (seg.length >= 20 && /^[a-zA-Z0-9._-]+$/.test(seg) && !seg.includes('.yaml') && !seg.includes('.yml')) {
          segs[i] = seg.slice(0, 4) + '…' + seg.slice(-3);
          segMutated = true;
        }
      }
      if (segMutated) {
        u.pathname = segs.join('/');
      }
      return u.toString();
    } catch (_) {
      return s.replace(/([?&](?:token|key|secret|pass|pwd|auth|sig|uuid)=)[^&\s]+/gi, '$1***');
    }
  }

  function redactLogLine(raw) {
    const s = String(raw == null ? '' : raw);
    if (!s) return '';
    return s
      .replace(/(Bearer\s+)[A-Za-z0-9._~+/=-]+/gi, '$1[REDACTED]')
      .replace(/((?:token|secret|password|passwd|api_?key|authorization)\s*[=:]\s*)([^\s,;'"&]+)/gi, '$1[REDACTED]')
      .replace(/([?&](?:token|key|secret|pass|pwd|auth|sig|uuid)=)[^&\s]+/gi, '$1[REDACTED]');
  }

  function normalizeUserinfo(raw) {
    if (!raw || typeof raw !== 'object') return null;
    const upload = Math.max(0, Number(raw.upload ?? raw.upload_bytes ?? 0) || 0);
    const download = Math.max(0, Number(raw.download ?? raw.download_bytes ?? 0) || 0);
    const total = Math.max(0, Number(raw.total ?? raw.total_bytes ?? 0) || 0);
    const expireRaw = Number(raw.expire ?? raw.expires_at_secs ?? 0);
    const expire = Number.isFinite(expireRaw) && expireRaw > 0 ? Math.floor(expireRaw) : 0;
    return { upload, download, total, expire };
  }

  function normalizeAutoProfile(raw) {
    if (!raw || typeof raw !== 'object') return null;
    const expiresMsRaw = raw.expires_at_ms != null ? Number(raw.expires_at_ms) : null;
    const userinfo = normalizeUserinfo(raw.userinfo);
    let expiresAtMs = Number.isFinite(expiresMsRaw) && expiresMsRaw > 0 ? expiresMsRaw : null;
    if (expiresAtMs === null && userinfo && userinfo.expire > 0) {
      expiresAtMs = userinfo.expire * 1000;
    }
    return {
      subscription_id: String(raw.subscription_id || raw.id || 'auto').trim() || 'auto',
      label: String(raw.label || raw.name || '').trim(),
      revision: Math.max(0, Number(raw.revision ?? 0) || 0),
      allowed: raw.allowed !== false,
      deny_reason: raw.deny_reason ? String(raw.deny_reason) : null,
      expires_at_ms: expiresAtMs,
      userinfo,
      node_count: Math.max(0, Number(raw.node_count ?? 0) || 0),
      confirmed_ip_group_count: Math.max(0, Number(raw.confirmed_ip_group_count ?? 0) || 0),
      last_synced_ms: typeof raw.last_synced_ms === 'number' && Number.isFinite(raw.last_synced_ms) ? raw.last_synced_ms : null,
      last_error: raw.last_error ? String(raw.last_error) : null,
    };
  }

  function normalizeCustomProfile(raw) {
    if (!raw || typeof raw !== 'object') return null;
    const id = String(raw.id || raw.profile_id || '').trim();
    if (!id || id === 'auto') return null;
    const url = String(raw.url || '').trim();
    const hasLocalFlag = Boolean(
      raw.is_local ||
      raw.source_type === 'local' ||
      raw.kind === 'local' ||
      (!url && (typeof raw.local_yaml === 'string' || raw.has_local_yaml)),
    );
    let intervalSecs = 0;
    if (typeof raw.auto_update_interval_secs === 'number' && Number.isFinite(raw.auto_update_interval_secs)) {
      intervalSecs = Math.max(0, Math.floor(raw.auto_update_interval_secs));
    } else if (typeof raw.update_interval_hours === 'number' && Number.isFinite(raw.update_interval_hours)) {
      intervalSecs = Math.max(0, Math.floor(raw.update_interval_hours) * 3600);
    }
    const name = String(raw.name || '').trim() || id;
    const userinfo = normalizeUserinfo(raw.userinfo);
    return {
      id,
      name,
      url,
      redacted_url: url ? redactUrlCredentials(url) : '',
      is_local: hasLocalFlag || !url,
      enabled: raw.enabled !== false,
      auto_update_interval_secs: intervalSecs,
      node_count: Math.max(0, Number(raw.node_count ?? 0) || 0),
      userinfo,
      last_synced_ms: typeof raw.last_synced_ms === 'number' && Number.isFinite(raw.last_synced_ms)
        ? raw.last_synced_ms
        : (typeof raw.updated_at_ms === 'number' && Number.isFinite(raw.updated_at_ms) ? raw.updated_at_ms : null),
      last_error: raw.last_error ? String(raw.last_error) : null,
      has_override: Boolean(raw.has_override || (typeof raw.override_yaml === 'string' && raw.override_yaml.trim())),
      applied_state: raw.applied_state ? String(raw.applied_state) : null,
    };
  }

  function normalizeSubscriptionsView(raw) {
    if (!raw || typeof raw !== 'object') {
      return {
        active_profile_id: 'auto',
        applied_profile_name: '',
        applied_revision: 0,
        prefs_revision: 0,
        auto_profile: null,
        custom_profiles: [],
        last_error: null,
      };
    }
    const activeId = String(
      raw.active_profile_id || raw.active_subscription_id || 'auto',
    ).trim() || 'auto';
    const rawCustom = Array.isArray(raw.custom_profiles)
      ? raw.custom_profiles
      : (Array.isArray(raw.custom_subscriptions) ? raw.custom_subscriptions : []);
    const customProfiles = [];
    const seen = new Set();
    for (const item of rawCustom) {
      const norm = normalizeCustomProfile(item);
      if (!norm || seen.has(norm.id)) continue;
      seen.add(norm.id);
      customProfiles.push(norm);
    }
    return {
      active_profile_id: activeId,
      applied_profile_name: String(raw.applied_profile_name || '').trim(),
      applied_revision: Math.max(0, Number(raw.applied_revision ?? 0) || 0),
      prefs_revision: Math.max(0, Number(raw.prefs_revision ?? 0) || 0),
      auto_profile: normalizeAutoProfile(raw.auto_profile),
      custom_profiles: customProfiles,
      last_error: raw.last_error
        ? String(raw.last_error)
        : (raw.last_sync_error ? String(raw.last_sync_error) : null),
    };
  }

  function normalizeFastConnectionsPayload(raw, fallbackStatus) {
    if (raw && typeof raw === 'object' && Array.isArray(raw.connections)) {
      return {
        connections: raw.connections,
        upload_total: Math.max(0, Number(raw.upload_total ?? raw.bytes_tx ?? 0) || 0),
        download_total: Math.max(0, Number(raw.download_total ?? raw.bytes_rx ?? 0) || 0),
        upload_speed_bps: Math.max(0, Number(raw.upload_speed_bps ?? raw.tx_bps ?? 0) || 0),
        download_speed_bps: Math.max(0, Number(raw.download_speed_bps ?? raw.rx_bps ?? 0) || 0),
        memory_bytes: Math.max(0, Number(raw.memory_bytes ?? raw.memory ?? 0) || 0),
        truncated: Boolean(raw.truncated),
        total_active: Math.max(0, Number(raw.total_active ?? raw.connections.length) || 0),
        runtime_generation: Math.max(0, Number(raw.runtime_generation || 0) || 0),
        from_fast_api: true,
      };
    }
    // Omitted `connections` field (`raw.connections === undefined`) or fallback status
    // cannot distinguish an empty active set from a legacy/partial payload -> `truncated = true`.
    const st = fallbackStatus && typeof fallbackStatus === 'object' ? fallbackStatus : raw;
    if (st && typeof st === 'object') {
      const conns = Array.isArray(st.live_connections) ? st.live_connections : [];
      return {
        connections: conns,
        upload_total: Math.max(0, Number(st.upload_total ?? st.bytes_tx ?? 0) || 0),
        download_total: Math.max(0, Number(st.download_total ?? st.bytes_rx ?? 0) || 0),
        upload_speed_bps: Math.max(0, Number(st.upload_speed_bps ?? st.tx_bps ?? 0) || 0),
        download_speed_bps: Math.max(0, Number(st.download_speed_bps ?? st.rx_bps ?? 0) || 0),
        memory_bytes: Math.max(0, Number(st.memory_bytes ?? st.memory ?? 0) || 0),
        truncated: true,
        total_active: Math.max(0, Number(st.total_active ?? conns.length) || 0),
        runtime_generation: Math.max(0, Number(st.runtime_generation || 0) || 0),
        from_fast_api: false,
      };
    }
    return {
      connections: [],
      upload_total: 0,
      download_total: 0,
      upload_speed_bps: 0,
      download_speed_bps: 0,
      memory_bytes: 0,
      truncated: true,
      total_active: 0,
      runtime_generation: 0,
      from_fast_api: false,
    };
  }

  function normalizeLogsPayload(raw, fallbackSinceSeq) {
    if (!raw || typeof raw !== 'object') {
      return {
        entries: [],
        next_seq: Math.max(0, Number(fallbackSinceSeq || 0) || 0),
        dropped: 0,
        dropped_before_seq: 0,
        stream_generation: 0,
        connected: false,
        stream_error: null,
        unsupported: false,
      };
    }
    const rawEntries = Array.isArray(raw.entries) ? raw.entries : [];
    const entries = [];
    let maxEntrySeq = 0;
    for (const item of rawEntries) {
      if (!item || typeof item !== 'object') continue;
      const seq = Math.max(0, Number(item.seq ?? 0) || 0);
      if (seq > maxEntrySeq) maxEntrySeq = seq;
      const tsMs = typeof item.ts_ms === 'number' && Number.isFinite(item.ts_ms)
        ? item.ts_ms
        : Date.now();
      const level = String(item.level || 'info').trim().toLowerCase() || 'info';
      const payload = String(item.payload ?? item.message ?? '');
      entries.push({ seq, ts_ms: tsMs, level, payload });
    }
    // Preserve exact `raw.next_seq` without adding +1 and without clamping up across stream_generation resets.
    const hasRawNextSeq = typeof raw.next_seq === 'number' && Number.isFinite(raw.next_seq);
    const nextSeq = hasRawNextSeq
      ? Math.max(0, Math.floor(raw.next_seq))
      : Math.max(maxEntrySeq, Math.max(0, Number(fallbackSinceSeq || 0) || 0));
    const droppedBeforeSeq = Math.max(0, Number(raw.dropped_before_seq ?? raw.dropped ?? 0) || 0);
    const streamGeneration = typeof raw.stream_generation === 'number' && Number.isFinite(raw.stream_generation)
      ? Math.max(0, Math.floor(raw.stream_generation))
      : 0;
    return {
      entries,
      next_seq: nextSeq,
      dropped: droppedBeforeSeq,
      dropped_before_seq: droppedBeforeSeq,
      stream_generation: streamGeneration,
      connected: raw.connected !== false,
      stream_error: raw.stream_error ? String(raw.stream_error) : null,
      unsupported: Boolean(raw.unsupported),
    };
  }

  function normalizeActionResult(raw, defaultStatus) {
    if (raw && typeof raw === 'object') {
      const status = typeof raw.status === 'string' && raw.status.trim()
        ? raw.status.trim().toLowerCase()
        : (raw.ok === false ? 'failed' : (defaultStatus || 'ok'));
      return {
        ok: raw.ok !== false && status !== 'failed' && status !== 'unsupported',
        status,
        detail: raw.detail ? String(raw.detail) : null,
        core_restarted: Boolean(raw.core_restarted),
        unsupported: status === 'unsupported',
        unknownCommand: false,
      };
    }
    return {
      ok: true,
      status: defaultStatus || 'ok',
      detail: null,
      core_restarted: false,
      unsupported: false,
      unknownCommand: false,
    };
  }

  function createVpnApi(invokeFn) {
    if (typeof invokeFn !== 'function') {
      throw new Error('createVpnApi requires an invoke function');
    }

    return {
      // ── Subscriptions & Profiles (authoritative daemon IPC) ────────
      async subscriptionsList() {
        const res = await invokeFn('cmd_vpn_subscriptions_list');
        return normalizeSubscriptionsView(res);
      },

      async subscriptionSync(profileId) {
        const res = await invokeFn('cmd_vpn_subscription_sync', {
          profileId: String(profileId || 'auto'),
        });
        return normalizeSubscriptionsView(res);
      },

      async subscriptionSelect(profileId) {
        const res = await invokeFn('cmd_vpn_subscription_select', {
          profileId: String(profileId || 'auto'),
        });
        return normalizeSubscriptionsView(res);
      },

      async subscriptionUpsert(input) {
        const args = {
          id: input && input.id ? String(input.id) : null,
          name: String((input && input.name) || '').trim(),
          url: input && input.url ? String(input.url).trim() : null,
          enabled: input ? input.enabled !== false : true,
          autoUpdateIntervalSecs:
            input && typeof input.autoUpdateIntervalSecs === 'number' && Number.isFinite(input.autoUpdateIntervalSecs)
              ? Math.max(0, Math.floor(input.autoUpdateIntervalSecs))
              : null,
          localYaml: input && typeof input.localYaml === 'string' ? input.localYaml : null,
          overrideYaml: input && typeof input.overrideYaml === 'string' ? input.overrideYaml : null,
        };
        const res = await invokeFn('cmd_vpn_subscription_upsert', args);
        return normalizeSubscriptionsView(res);
      },

      async subscriptionRemove(profileId) {
        const res = await invokeFn('cmd_vpn_subscription_remove', {
          profileId: String(profileId || ''),
        });
        return normalizeSubscriptionsView(res);
      },

      async profileDocGet(profileId) {
        const res = await invokeFn('cmd_vpn_profile_doc_get', {
          profileId: String(profileId || 'auto'),
        });
        const doc = res && typeof res === 'object' ? res : {};
        const editable = typeof doc.editable === 'boolean'
          ? doc.editable
          : (typeof doc.read_only_source === 'boolean' ? !doc.read_only_source : true);
        const compiledPreview = typeof doc.compiled_preview_yaml === 'string'
          ? doc.compiled_preview_yaml
          : (typeof doc.effective_yaml_preview === 'string' ? doc.effective_yaml_preview : '');
        const error = doc.error
          ? String(doc.error)
          : (doc.last_error ? String(doc.last_error) : null);
        return {
          profile_id: String(doc.profile_id || profileId || 'auto'),
          raw_yaml: typeof doc.raw_yaml === 'string' ? doc.raw_yaml : '',
          override_yaml: typeof doc.override_yaml === 'string' ? doc.override_yaml : '',
          compiled_preview_yaml: compiledPreview,
          editable,
          error,
        };
      },

      async profileDocSave({ profileId, rawYaml, overrideYaml }) {
        const res = await invokeFn('cmd_vpn_profile_doc_save', {
          profileId: String(profileId || 'auto'),
          rawYaml: typeof rawYaml === 'string' ? rawYaml : null,
          overrideYaml: typeof overrideYaml === 'string' ? overrideYaml : null,
        });
        const out = res && typeof res === 'object' ? res : {};
        return {
          ok: out.ok !== false && !out.error,
          applied: Boolean(out.applied || out.activated),
          error: out.error ? String(out.error) : null,
        };
      },

      // ── Fast-Path Runtime Actions (feature-detected fallback) ──────
      async setMode(mode) {
        const m = String(mode || 'rule').trim().toLowerCase();
        try {
          const res = await invokeFn('cmd_vpn_set_mode', { mode: m });
          return { mode: m, result: res, fastPath: true };
        } catch (err) {
          if (!isUnknownCommandError(err)) throw err;
          const status = await invokeFn('cmd_vpn_apply', { req: { route_mode: m } });
          return { mode: m, status, result: status, fastPath: false };
        }
      },

      async selectMember(group, member) {
        try {
          const res = await invokeFn('cmd_vpn_select_member', { group, member });
          return { result: res, fastPath: true };
        } catch (err) {
          if (!isUnknownCommandError(err)) throw err;
          const status = await invokeFn('cmd_vpn_select_group', { group, member });
          return { status, result: status, fastPath: false };
        }
      },

      async probeGroup(group, url, timeoutMs) {
        const args = { group, url, timeoutMs };
        try {
          const res = await invokeFn('cmd_vpn_probe_group', args);
          return { result: res, fastPath: true };
        } catch (err) {
          if (!isUnknownCommandError(err)) throw err;
          const items = await invokeFn('cmd_vpn_probe', args);
          return { items, result: items, fastPath: false };
        }
      },

      async connectionsFast() {
        try {
          const res = await invokeFn('cmd_vpn_connections_fast');
          return normalizeFastConnectionsPayload(res, null);
        } catch (err) {
          if (!isUnknownCommandError(err)) throw err;
          const status = await invokeFn('cmd_vpn_status');
          return Object.assign(normalizeFastConnectionsPayload(null, status), {
            fallbackStatus: status,
          });
        }
      },

      async logsFetch({ level, sinceSeq, limit }) {
        try {
          const res = await invokeFn('cmd_vpn_logs', {
            level: level && level !== 'all' ? String(level) : null,
            sinceSeq: typeof sinceSeq === 'number' && Number.isFinite(sinceSeq) ? Math.max(0, Math.floor(sinceSeq)) : 0,
            limit: typeof limit === 'number' && Number.isFinite(limit) ? Math.max(1, Math.floor(limit)) : 200,
          });
          return normalizeLogsPayload(res, sinceSeq);
        } catch (err) {
          if (isUnknownCommandError(err)) {
            return {
              entries: [],
              next_seq: Math.max(0, Number(sinceSeq || 0) || 0),
              dropped: 0,
              dropped_before_seq: 0,
              stream_generation: 0,
              connected: false,
              stream_error: null,
              unsupported: true,
            };
          }
          throw err;
        }
      },

      async logsClear() {
        try {
          await invokeFn('cmd_vpn_logs_clear');
          return { ok: true, unsupported: false };
        } catch (err) {
          if (isUnknownCommandError(err)) {
            return { ok: true, unsupported: true };
          }
          throw err;
        }
      },

      async flushFakeIp() {
        try {
          const res = await invokeFn('cmd_vpn_flush_fakeip');
          return normalizeActionResult(res, 'flushed');
        } catch (err) {
          if (isUnknownCommandError(err)) {
            return {
              ok: false,
              status: 'unsupported',
              detail: errMessage(err),
              core_restarted: false,
              unsupported: true,
              unknownCommand: true,
            };
          }
          throw err;
        }
      },

      async updateGeodata() {
        try {
          const res = await invokeFn('cmd_vpn_update_geodata');
          return normalizeActionResult(res, 'updated');
        } catch (err) {
          if (isUnknownCommandError(err)) {
            return {
              ok: false,
              status: 'unsupported',
              detail: errMessage(err),
              core_restarted: false,
              unsupported: true,
              unknownCommand: true,
            };
          }
          throw err;
        }
      },

      async restartCore() {
        try {
          const res = await invokeFn('cmd_vpn_restart_core');
          return normalizeActionResult(res, 'restarted');
        } catch (err) {
          if (isUnknownCommandError(err)) {
            return {
              ok: false,
              status: 'unsupported',
              detail: errMessage(err),
              core_restarted: false,
              unsupported: true,
              unknownCommand: true,
            };
          }
          throw err;
        }
      },
    };
  }

  const exported = {
    createVpnApi,
    isUnknownCommandError,
    redactUrlCredentials,
    redactLogLine,
    normalizeAutoProfile,
    normalizeCustomProfile,
    normalizeSubscriptionsView,
    normalizeFastConnectionsPayload,
    normalizeLogsPayload,
    normalizeActionResult,
  };

  if (root && typeof root === 'object') {
    root.MeshHarborVpnModules = root.MeshHarborVpnModules || {};
    root.MeshHarborVpnModules.api = exported;
  }
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = exported;
  }
})(typeof window !== 'undefined' ? window : globalThis);
