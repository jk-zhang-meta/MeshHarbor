// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
/*
 * Recordings view (FR-85): record this screen, choose where recordings are
 * saved, and manage the saved ones.
 *
 * Every refresh is ONE LocalAPI connection (`cmd_recordings_view`): every
 * second while a recording runs, every 5 s otherwise, and only while the
 * view is visible. A failed refresh keeps the last good data on screen and
 * says why (the FR-84 D1 rule). Saved recordings are keyed rows patched in
 * place, so a button never moves under the cursor. Everything is built with
 * createElement + textContent (no innerHTML).
 *
 * The daemon decides everything that matters: who may record (the console
 * user), where files go (`record_dir`, validated there), and what a name may
 * be. This page only asks.
 */
(function () {
  'use strict';
  const {
    $,
    invoke,
    show,
    hide,
    setText,
    fmtBytes,
    on,
    get,
    appMode,
    isPersonalSignedIn,
    formatGuiError,
    hasLeakyRawError,
    parseGuiError,
  } = window.MeshHarbor;
  const t = (key, params, fallback) =>
    window.MeshHarborI18n ? window.MeshHarborI18n.t(key, params) : fallback;

  /* ── pure helpers (exported for the unit tests) ─────────────────── */

  // `m:ss`, or `h:mm:ss` past the hour.
  function fmtDuration(ms) {
    const s = Math.floor(Math.max(0, Number(ms) || 0) / 1000);
    const h = Math.floor(s / 3600);
    const m = Math.floor((s % 3600) / 60);
    const ss = String(s % 60).padStart(2, '0');
    return h > 0 ? h + ':' + String(m).padStart(2, '0') + ':' + ss : m + ':' + ss;
  }

  // One phrase per closed stop reason (`sidecar.rs` StopReason) and per
  // refusal code. A code this page has never heard of (a newer service)
  // reads as itself rather than as nothing.
  const ENDINGS = {
    requested: 'stopped',
    host_stopped: 'stopped on this device',
    session_ended: 'the remote session ended',
    session_changed: 'the signed-in user changed',
    display_changed: 'the display changed size',
    disk_low: 'the disk was nearly full',
    max_duration: 'it reached the maximum length',
    encoder_failed: 'the video encoder failed',
    capture_failed: 'screen capture failed',
    gate_revoked: 'remote recording was switched off',
    parent_gone: 'the device service stopped',
    interrupted: 'it was cut off, and recovered afterwards',
    recorder_exited: 'the recorder exited unexpectedly',
    start_timeout: 'the recorder did not start in time',
    no_frame: 'no picture came from the screen',
    encoder_unavailable: 'no video encoder could be opened',
    folder_unwritable: 'the folder could not be written',
    audio_unavailable: 'this device cannot record audio',
    system_audio_unavailable: 'computer audio could not be captured on this device',
    mic_unavailable: 'the microphone could not be opened',
    audio_failed: 'the audio failed, and the rest was recorded without it',
  };

  function describeEnding(reason) {
    if (Object.prototype.hasOwnProperty.call(ENDINGS, reason)) {
      return t('rec.end.' + reason, null, ENDINGS[reason]);
    }
    return reason ? String(reason) : t('rec.end.unknown', null, 'unknown');
  }

  // How the last recording ended, in one sentence.
  function describeLast(last) {
    if (!last) return '';
    const head = last.path
      ? t(
          'rec.last.head',
          { duration: fmtDuration(last.duration_ms), size: fmtBytes(last.bytes) },
          'Last recording: ' + fmtDuration(last.duration_ms) + ', ' + fmtBytes(last.bytes),
        )
      : t('rec.last.didNotStart', null, 'The last recording did not start');
    const why = last.reason === 'requested' ? '' : ' — ' + describeEnding(last.reason);
    const rawDetail = last.detail ? String(last.detail).trim() : '';
    let detail = '';
    if (rawDetail) {
      const isStructured = typeof parseGuiError === 'function' && !!parseGuiError(rawDetail);
      const isLeaky =
        (typeof hasLeakyRawError === 'function' && hasLeakyRawError(rawDetail)) ||
        /[\\/]|\bos error\b|\berror\b|failed|denied|errno/i.test(rawDetail);
      if (isStructured) {
        detail = ' (' + errorText(rawDetail, 'recordings') + ')';
      } else if (!isLeaky && (last.reason === 'requested' || last.reason === 'host_stopped')) {
        detail = ' (' + rawDetail + ')';
      }
    }
    return head + why + detail + '.';
  }

  function fmtWhen(rfc3339) {
    if (!rfc3339) return '—';
    const d = new Date(rfc3339);
    if (Number.isNaN(d.getTime())) return String(rfc3339);
    if (window.MeshHarbor && typeof window.MeshHarbor.fmtLocaleDateTime === 'function') {
      return window.MeshHarbor.fmtLocaleDateTime(d);
    }
    const locale =
      window.MeshHarborI18n && window.MeshHarborI18n.getLang() === 'zh-CN' ? 'zh-CN' : 'en-US';
    return d.toLocaleString(locale);
  }

  function errorText(e, op) {
    if (typeof formatGuiError === 'function') return formatGuiError(e, op || 'recordings');
    return String(e && e.message ? e.message : e);
  }

  function safeReasonText(reason, op) {
    if (!reason) return '';
    const s = String(reason).trim();
    if (
      (typeof parseGuiError === 'function' && parseGuiError(s)) ||
      (typeof hasLeakyRawError === 'function' && hasLeakyRawError(s))
    ) {
      return errorText(s, op);
    }
    return s;
  }

  function isBootingNow() {
    return typeof appMode === 'function' && appMode() === 'booting';
  }

  function isSignedInNow() {
    if (typeof appMode === 'function') return appMode() === 'signedIn';
    if (typeof isPersonalSignedIn === 'function') return !!isPersonalSignedIn();
    return true;
  }

  function epochNow() {
    return typeof get === 'function' ? (get('authEpoch') || 0) : 0;
  }

  /* ── state ──────────────────────────────────────────────────────── */

  let lastGood = null; // the last view that rendered
  let inFlight = 0; // refreshes outstanding — a count, not a flag (FR-84 D1)
  let lastRefreshAt = 0;
  let pollTimer = null;
  let busy = false; // a start / stop / folder change in flight
  let busyOpSeq = 0;
  let remoteOpSeq = 0;
  let refreshOpSeq = 0;
  let pendingDelete = null; // the name whose Delete was clicked once
  let pendingRecordingError = null; // P1-3: queued error arriving while appMode === 'booting'
  const rows = new Map(); // name → { tr, cells, del }

  function visible() {
    if (typeof document !== 'undefined' && (document.hidden === true || document.visibilityState === 'hidden')) {
      return false;
    }
    const s = $('view-recordings');
    return !!s && !s.hidden;
  }

  function stopPollTimer() {
    if (pollTimer !== null) {
      clearTimeout(pollTimer);
      pollTimer = null;
    }
  }

  function resetRecordingsState() {
    stopPollTimer();
    busyOpSeq += 1;
    remoteOpSeq += 1;
    refreshOpSeq += 1;
    inFlight = 0;
    lastGood = null;
    lastRefreshAt = 0;
    busy = false;
    remoteBusy = false;
    pendingDelete = null;
    canEdit = false;
    for (const row of rows.values()) {
      if (row.tr && typeof row.tr.remove === 'function') row.tr.remove();
    }
    rows.clear();
    const body = $('rec-body');
    if (body) body.replaceChildren();
    const table = $('rec-table');
    if (table) table.hidden = true;
    const empty = $('rec-empty');
    if (empty) empty.hidden = false;
    const en = $('rec-remote-enabled');
    if (en) { en.checked = false; en.disabled = true; }
    const au = $('rec-remote-audio');
    if (au) { au.checked = false; au.disabled = true; }
    for (const id of [
      'rec-remote',
      'rec-banner',
      'rec-live',
      'rec-unavailable',
      'rec-system-audio-unavailable',
      'rec-last',
      'rec-folder-note',
      'rec-folder-reason',
      'rec-remote-audio-unavailable',
      'rec-remote-error',
      'rec-error',
      'rec-folder-error',
      'rec-list-error',
    ]) {
      const el = $(id);
      if (el) hide(el);
    }
    setText('rec-folder', '—');
    setControlsEnabled(false);
  }

  function isActive(view) {
    return !!(view && view.state && view.state.active);
  }

  // #1760 — why this device's service cannot record what the computer plays
  // (a Mac, until ScreenCaptureKit; a service built without audio capture),
  // said by the service ahead of any start; null where it can, and from a
  // service older than the field.
  function systemAudioUnavailable(view) {
    const st = (view && view.state) || {};
    return st.system_audio_unavailable_reason ? String(st.system_audio_unavailable_reason) : null;
  }

  /* ── render ─────────────────────────────────────────────────────── */

  function setControlsEnabled(enabled) {
    for (const id of ['rec-start', 'rec-stop', 'rec-fps', 'rec-encoder', 'rec-folder-change', 'rec-folder-default', 'rec-folder-open']) {
      const el = $(id);
      if (el) el.disabled = !enabled;
    }
  }

  function renderControl(view) {
    const st = view.state || {};
    const rec = isActive(view);
    if (rec) {
      setText('rec-live-time', fmtDuration(st.duration_ms));
      show($('rec-live'));
      const parts = [fmtDuration(st.duration_ms), fmtBytes(st.bytes)];
      if (st.encoder) parts.push(st.encoder);
      if (st.system_audio || st.microphone) {
        parts.push(
          st.system_audio && st.microphone
            ? t('rec.live.audioBoth', null, 'computer audio + microphone')
            : st.system_audio
              ? t('rec.live.audioSystem', null, 'computer audio')
              : t('rec.live.audioMic', null, 'microphone'),
        );
      }
      if (st.width && st.height) parts.push(st.width + '×' + st.height + ' @ ' + st.fps + ' fps');
      // FR-85 P3b — a remote controller's recording says whose it is.
      const lead = st.remote_controller
        ? t('rec.live.forRemote', { who: st.remote_controller }, 'Recording for ' + st.remote_controller + ' (remote)')
        : t('rec.live.local', null, 'Recording');
      setText('rec-status', lead + ' — ' + parts.join(', '));
    } else {
      hide($('rec-live'));
      setText('rec-status', t('rec.notRecording', null, 'Not recording.'));
    }
    // A service that cannot record here says why ahead of time (no recorder
    // in this build; SYSTEM/root until the recorder runs as you): Start is
    // greyed out with the reason beside it, never a button that only fails.
    const can = st.available !== false;
    const why = $('rec-unavailable');
    if (!can && !rec) {
      const noReason = t('rec.noReasonGiven', null, 'no reason given');
      const safeWhy = safeReasonText(st.unavailable_reason, 'recordings') || noReason;
      why.textContent = t(
        'rec.unavailable',
        { reason: safeWhy },
        'Recording is not available here: ' + safeWhy + '.',
      );
      show(why);
    } else {
      hide(why);
    }
    $('rec-start').hidden = rec;
    $('rec-stop').hidden = !rec;
    $('rec-start').disabled = busy || !can;
    $('rec-stop').disabled = busy;
    // The options apply to the NEXT recording; locked while one runs.
    $('rec-fps').disabled = rec || busy || !can;
    $('rec-encoder').disabled = rec || busy || !can;
    // #1760 — where the service cannot record what the computer plays, the
    // box is greyed out, unticked, with the words beside it: never a box
    // that only fails (the recorder would refuse `system_audio_unavailable`
    // and the person would learn why only from the last-recording line).
    const noSystemAudio = systemAudioUnavailable(view);
    const sys = $('rec-system-audio');
    sys.disabled = rec || busy || !can || !!noSystemAudio;
    if (noSystemAudio) sys.checked = false;
    const sysWhy = $('rec-system-audio-unavailable');
    if (noSystemAudio) {
      sysWhy.textContent = t(
        'rec.sysAudioUnavailable',
        { reason: noSystemAudio },
        'Computer audio is not available here: ' + noSystemAudio + '.',
      );
      show(sysWhy);
    } else {
      hide(sysWhy);
    }
    $('rec-microphone').disabled = rec || busy || !can;
    const lastEl = $('rec-last');
    if (!rec && st.last) {
      lastEl.textContent = describeLast(st.last);
      show(lastEl);
    } else {
      hide(lastEl);
    }
  }

  function renderFolder(view) {
    const listing = view.listing || {};
    setText('rec-folder', listing.dir || '—');
    const chosen = view.record_dir || null;
    setText(
      'rec-folder-note',
      chosen ? t('rec.folderChosen', null, 'A folder you chose.') : t('rec.folderDefault', null, 'The default folder.'),
    );
    show($('rec-folder-note'));
    $('rec-folder-default').hidden = !chosen;
    $('rec-folder-change').disabled = busy;
    $('rec-folder-default').disabled = busy;
    $('rec-folder-open').disabled = false;
    const reason = $('rec-folder-reason');
    if (listing.folder_reason) {
      const safeReason = safeReasonText(listing.folder_reason, 'recordings');
      reason.textContent = t(
        'rec.folderReason',
        { reason: safeReason },
        'Not the usual folder: ' + safeReason + '.',
      );
      show(reason);
    } else {
      hide(reason);
    }
  }

  /* ── FR-85 P3b — the remote-recording gates ─────────────────────── */

  let remoteBusy = false;

  function renderRemote(view) {
    const card = $('rec-remote');
    const g = view.remote;
    if (!isSignedInNow() || !g) {
      hide(card);
      return;
    }
    show(card);
    const en = $('rec-remote-enabled');
    const au = $('rec-remote-audio');
    // #1760 — where the service cannot record what the computer plays, the
    // effective gate is OFF whatever the key says (the device never
    // advertises `remote-audio` there), so the toggle is greyed out,
    // unticked, with the words: switching it on would change nothing.
    const noSystemAudio = systemAudioUnavailable(view);
    // Never repaint a box while its change is in flight.
    if (!remoteBusy) {
      en.checked = !!g.enabled;
      au.checked = !!g.audio && !noSystemAudio;
    }
    en.disabled = remoteBusy;
    // Computer audio means nothing until remote recording is allowed.
    au.disabled = remoteBusy || !g.enabled || !!noSystemAudio;
    const why = $('rec-remote-audio-unavailable');
    if (noSystemAudio) {
      why.textContent = t(
        'rec.remoteAudioUnavailable',
        { reason: noSystemAudio },
        "Computer audio can't be included: " + noSystemAudio + '.',
      );
      show(why);
    } else {
      hide(why);
    }
  }

  async function setRemote(key, onVal) {
    if (!isSignedInNow()) return;
    const epoch = epochNow();
    const myOp = ++remoteOpSeq;
    remoteBusy = true;
    hide($('rec-remote-error'));
    try {
      await invoke('cmd_config_set', { key, value: onVal ? 'true' : 'false' });
    } catch (e) {
      if (!isSignedInNow() || epoch !== epochNow() || myOp !== remoteOpSeq) return;
      const el = $('rec-remote-error');
      if (el) {
        el.textContent = errorText(e, 'recordings_remote');
        show(el);
      }
    } finally {
      if (epoch !== epochNow() || myOp !== remoteOpSeq) return;
      remoteBusy = false;
      if (isSignedInNow()) await refresh({ force: true });
    }
  }

  function smallButton(label, onClick) {
    const b = document.createElement('button');
    b.type = 'button';
    b.className = 'sm';
    b.textContent = label;
    b.addEventListener('click', onClick);
    return b;
  }

  function makeRow(name) {
    const tr = document.createElement('tr');
    tr.dataset.name = name;
    const cells = {};
    for (const k of ['name', 'when', 'len', 'size', 'by']) {
      const td = document.createElement('td');
      tr.appendChild(td);
      cells[k] = td;
    }
    cells.name.className = 'mono small';
    const act = document.createElement('td');
    const wrap = document.createElement('div');
    wrap.className = 'actions';
    wrap.style.margin = '0';
    const del = smallButton(t('rec.btn.delete', null, 'Delete'), () => void deleteRecording(name));
    del.classList.add('danger');
    // FR-85 P5c — only where this device's service has the export engine.
    const edit = smallButton(t('rec.btn.edit', null, 'Edit'), () => void editRecording(name));
    edit.hidden = !canEdit;
    const play = smallButton(t('rec.btn.play', null, 'Play'), () => void openRecording(name, false));
    const showBtn = smallButton(t('rec.btn.show', null, 'Show'), () => void openRecording(name, true));
    wrap.append(play, edit, showBtn, del);
    act.appendChild(wrap);
    tr.appendChild(act);
    return { tr, cells, play, edit, showBtn, del };
  }

  /* ── FR-85 P5c — the Edit view (`editor.js`) ────────────────────── */

  let canEdit = false;

  function askEngine() {
    const editor = window.MeshHarborEditor;
    if (!editor || !isSignedInNow()) return;
    const epoch = epochNow();
    void editor.engineAvailable().then((ok) => {
      if (!isSignedInNow() || epoch !== epochNow()) return;
      canEdit = ok;
      for (const row of rows.values()) row.edit.hidden = !ok;
    });
  }

  async function editRecording(name) {
    if (!isSignedInNow()) return;
    const epoch = epochNow();
    hide($('rec-list-error'));
    try {
      await window.MeshHarborEditor.open(name);
    } catch (e) {
      if (!isSignedInNow() || epoch !== epochNow()) return;
      const el = $('rec-list-error');
      if (el) {
        el.textContent = errorText(e, 'recording_edit');
        show(el);
      }
    }
  }

  function fillRow(row, it) {
    row.cells.name.textContent = it.name;
    row.cells.when.textContent = fmtWhen(it.started_at);
    row.cells.len.textContent = it.duration_ms ? fmtDuration(it.duration_ms) : '—';
    row.cells.size.textContent = fmtBytes(it.bytes);
    row.cells.by.textContent =
      it.origin === 'remote'
        ? t('rec.byRemote', null, 'Remote') + (it.controller ? ' · ' + it.controller : '')
        : t('rec.byThisDevice', null, 'This device');
    row.tr.title =
      it.stop_reason && it.stop_reason !== 'requested'
        ? t('rec.endedTip', { reason: describeEnding(it.stop_reason) }, 'Ended: ' + describeEnding(it.stop_reason))
        : '';
    row.play.textContent = t('rec.btn.play', null, 'Play');
    row.edit.textContent = t('rec.btn.edit', null, 'Edit');
    row.showBtn.textContent = t('rec.btn.show', null, 'Show');
    row.del.textContent =
      pendingDelete === it.name
        ? t('rec.btn.confirmDelete', null, 'Confirm delete')
        : t('rec.btn.delete', null, 'Delete');
  }

  function renderList(view) {
    const items = (view.listing && view.listing.items) || [];
    const body = $('rec-body');
    const names = new Set(items.map((i) => i.name));
    for (const [name, row] of rows) {
      if (!names.has(name)) {
        row.tr.remove();
        rows.delete(name);
        if (pendingDelete === name) pendingDelete = null;
      }
    }
    let prev = null;
    for (const it of items) {
      let row = rows.get(it.name);
      if (!row) {
        row = makeRow(it.name);
        rows.set(it.name, row);
      }
      fillRow(row, it);
      // Keep the daemon's order (newest first) without touching a row that
      // is already where it belongs.
      const want = prev ? prev.nextSibling : body.firstChild;
      if (want !== row.tr) body.insertBefore(row.tr, want);
      prev = row.tr;
    }
    $('rec-table').hidden = items.length === 0;
    $('rec-empty').hidden = items.length !== 0;
  }

  function render(view) {
    if (!isSignedInNow()) {
      resetRecordingsState();
      return;
    }
    const banner = $('rec-banner');
    if (!view || !view.available) {
      const why = view && view.reason ? view.reason : t('rec.bannerNoAnswer', null, 'the device service did not answer');
      banner.textContent = lastGood
        ? t('rec.bannerUnavailableLastGood', { why }, 'Live data unavailable — ' + why + '. Showing the last good data.')
        : t('rec.bannerUnavailable', { why }, 'Live data unavailable — ' + why + '.');
      show(banner);
      if (!lastGood) setControlsEnabled(false);
      return;
    }
    if (view.unsupported) {
      banner.textContent = t(
        'rec.bannerUnsupported',
        null,
        'This device service has no screen recorder yet — update it to record.',
      );
      show(banner);
      setControlsEnabled(false);
      lastGood = null;
      return;
    }
    hide(banner);
    lastGood = view;
    renderControl(view);
    renderFolder(view);
    renderRemote(view);
    renderList(view);
  }

  /* ── refresh ────────────────────────────────────────────────────── */

  function scheduleNextPoll() {
    stopPollTimer();
    if (!isSignedInNow() || !visible()) return;
    // Fast 1 s cadence while actively recording; gentle 15 s cadence when
    // viewing Recordings idle (actions/view-entry/visibility still refresh immediately).
    const period = isActive(lastGood) ? 1000 : 15000;
    const elapsed = Math.max(0, Date.now() - lastRefreshAt);
    const delay = Math.max(250, period - elapsed);
    pollTimer = setTimeout(() => {
      pollTimer = null;
      if (!isSignedInNow() || !visible()) return;
      if (inFlight > 0) {
        scheduleNextPoll();
        return;
      }
      void refresh();
    }, delay);
  }

  async function refresh(opts) {
    if (!isSignedInNow()) return;
    const force = !!(opts && opts.force);
    if (!force && (!visible() || inFlight > 0)) return;
    stopPollTimer();
    const epoch = epochNow();
    const myRefresh = refreshOpSeq;
    inFlight += 1;
    lastRefreshAt = Date.now();
    try {
      const view = await invoke('cmd_recordings_view');
      if (!isSignedInNow() || epoch !== epochNow() || myRefresh !== refreshOpSeq) return;
      render(view);
    } catch (e) {
      if (!isSignedInNow() || epoch !== epochNow() || myRefresh !== refreshOpSeq) return;
      render({ available: false, reason: errorText(e, 'recordings_view') });
    } finally {
      if (epoch === epochNow() && myRefresh === refreshOpSeq) {
        inFlight = Math.max(0, inFlight - 1);
        scheduleNextPoll();
      }
    }
  }

  /* ── actions ────────────────────────────────────────────────────── */

  async function withBusy(errorId, label, fn) {
    if (busy || !isSignedInNow()) return;
    const epoch = epochNow();
    const myOp = ++busyOpSeq;
    busy = true;
    hide($(errorId));
    const btn = label && $(label.id);
    const before = btn ? btn.textContent : null;
    if (btn) btn.textContent = label.text;
    if (lastGood) renderControl(lastGood);
    try {
      await fn();
    } catch (e) {
      if (isSignedInNow() && epoch === epochNow() && myOp === busyOpSeq) {
        const el = $(errorId);
        if (el) {
          el.textContent = errorText(e, 'recordings');
          show(el);
        }
      }
    } finally {
      if (epoch !== epochNow() || myOp !== busyOpSeq) return;
      if (btn) btn.textContent = before;
      busy = false;
      if (isSignedInNow()) await refresh({ force: true });
    }
  }

  function start() {
    return withBusy('rec-error', { id: 'rec-start', text: t('rec.starting', null, 'Starting…') }, () =>
      invoke('cmd_record_start', {
        fps: Number($('rec-fps').value) || 30,
        encoder: $('rec-encoder').value || 'auto',
        // FR-85 P1c — both OFF unless ticked.
        systemAudio: !!$('rec-system-audio').checked,
        microphone: !!$('rec-microphone').checked,
      }),
    );
  }

  function stop() {
    // The answer comes once the file is final — a long recording's remux
    // copies every byte once, so say what the wait is.
    return withBusy('rec-error', { id: 'rec-stop', text: t('rec.finishing', null, 'Finishing the file…') }, () =>
      invoke('cmd_record_stop'),
    );
  }

  function notifyConfigChanged(key) {
    if (typeof document !== 'undefined' && typeof document.dispatchEvent === 'function' && typeof CustomEvent === 'function') {
      document.dispatchEvent(new CustomEvent('meshharbor:config-changed', { detail: { key } }));
    }
  }

  function changeFolder() {
    return withBusy('rec-folder-error', null, async () => {
      const current = lastGood && lastGood.listing ? lastGood.listing.dir : null;
      const picked = await invoke('cmd_pick_record_dir', { current });
      if (picked) {
        await invoke('cmd_config_set', { key: 'record_dir', value: picked });
        notifyConfigChanged('record_dir');
      }
    });
  }

  function useDefaultFolder() {
    return withBusy('rec-folder-error', null, async () => {
      await invoke('cmd_config_set', { key: 'record_dir', value: null });
      notifyConfigChanged('record_dir');
    });
  }

  async function openRecording(name, reveal) {
    if (!isSignedInNow()) return;
    const epoch = epochNow();
    hide($('rec-list-error'));
    try {
      await invoke('cmd_recording_open', { name, reveal });
    } catch (e) {
      if (!isSignedInNow() || epoch !== epochNow()) return;
      const el = $('rec-list-error');
      if (el) {
        el.textContent = errorText(e, 'recording_open');
        show(el);
      }
    }
  }

  async function openFolder() {
    if (!isSignedInNow()) return;
    const epoch = epochNow();
    hide($('rec-folder-error'));
    try {
      await invoke('cmd_recording_open', { name: null, reveal: false });
    } catch (e) {
      if (!isSignedInNow() || epoch !== epochNow()) return;
      const el = $('rec-folder-error');
      if (el) {
        el.textContent = errorText(e, 'recording_open');
        show(el);
      }
    }
  }

  // Two clicks, no modal: the first arms the button for 4 s.
  async function deleteRecording(name) {
    if (!isSignedInNow()) return;
    if (pendingDelete !== name) {
      pendingDelete = name;
      if (lastGood) renderList(lastGood);
      const epoch = epochNow();
      setTimeout(() => {
        if (pendingDelete === name && epoch === epochNow()) {
          pendingDelete = null;
          if (lastGood && isSignedInNow()) renderList(lastGood);
        }
      }, 4000);
      return;
    }
    const epoch = epochNow();
    pendingDelete = null;
    hide($('rec-list-error'));
    try {
      await invoke('cmd_recording_delete', { name });
    } catch (e) {
      if (!isSignedInNow() || epoch !== epochNow()) return;
      const el = $('rec-list-error');
      if (el) {
        el.textContent = errorText(e, 'recording_delete');
        show(el);
      }
    }
    if (isSignedInNow() && epoch === epochNow()) await refresh({ force: true });
  }

  /* ── boot ───────────────────────────────────────────────────────── */

  function boot() {
    const startBtn = $('rec-start');
    if (startBtn) startBtn.addEventListener('click', () => void start());
    const stopBtn = $('rec-stop');
    if (stopBtn) stopBtn.addEventListener('click', () => void stop());
    const changeBtn = $('rec-folder-change');
    if (changeBtn) changeBtn.addEventListener('click', () => void changeFolder());
    const defaultBtn = $('rec-folder-default');
    if (defaultBtn) defaultBtn.addEventListener('click', () => void useDefaultFolder());
    const openBtn = $('rec-folder-open');
    if (openBtn) openBtn.addEventListener('click', () => void openFolder());
    const remoteEnabled = $('rec-remote-enabled');
    if (remoteEnabled) {
      remoteEnabled.addEventListener('change', (ev) => {
        void setRemote('record_remote_enabled', ev.target.checked);
      });
    }
    const remoteAudio = $('rec-remote-audio');
    if (remoteAudio) {
      remoteAudio.addEventListener('change', (ev) => {
        void setRemote('record_remote_audio', ev.target.checked);
      });
    }
    if (typeof on === 'function') {
      on('identityReset', () => {
        pendingRecordingError = null;
        resetRecordingsState();
      });
      const onAuthResolved = () => {
        if (isBootingNow()) return;
        if (!isSignedInNow()) {
          pendingRecordingError = null;
          resetRecordingsState();
          return;
        }
        askEngine();
        if (pendingRecordingError !== null) {
          const queued = pendingRecordingError;
          pendingRecordingError = null;
          showError(queued);
          return;
        }
        if (visible()) void refresh({ force: true });
      };
      on('auth', onAuthResolved);
      on('status', () => {
        if (pendingRecordingError !== null && !isBootingNow()) {
          onAuthResolved();
        }
      });
    }
    document.addEventListener('meshharbor:daemon-events', (ev) => {
      const detail = ev && ev.detail;
      if (!detail || (!detail.sessions && !detail.config && !detail.reconnected)) return;
      if (isSignedInNow() && visible()) {
        void refresh({ force: true });
      }
    });
    document.addEventListener('meshharbor:view', (ev) => {
      if (ev.detail === 'recordings' && isSignedInNow() && visible()) {
        void refresh({ force: true });
      } else {
        stopPollTimer();
      }
    });
    document.addEventListener('visibilitychange', () => {
      if (visible() && isSignedInNow()) {
        void refresh({ force: true });
      } else {
        stopPollTimer();
      }
    });
    // An export lands in the folder: the list shows it on the way back.
    document.addEventListener('meshharbor:editor-closed', () => {
      if (isSignedInNow() && visible()) void refresh({ force: true });
    });
    document.addEventListener('meshharbor:lang', () => {
      if (isSignedInNow() && lastGood) render(lastGood);
    });
    if (!isSignedInNow()) {
      resetRecordingsState();
    } else {
      askEngine();
      if (visible()) void refresh({ force: true });
    }
    if (window.__meshharbor_pending_recording_error) {
      const pendingErr = window.__meshharbor_pending_recording_error;
      window.__meshharbor_pending_recording_error = null;
      showError(pendingErr);
    }
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', boot);
  else boot();

  // The tray's Start/Stop reports a refusal here — it has nowhere else to
  // put a sentence (tray.rs `toggle_recording`).
  function showError(message) {
    // P1-3: during cold boot, initial account/mode resolution may still be
    // pending when cmd_window_ready replays the recording error. Queue it until
    // mode resolves instead of discarding it!
    if (isBootingNow()) {
      pendingRecordingError = String(message || '');
      return;
    }
    if (!isSignedInNow()) {
      pendingRecordingError = null;
      return;
    }
    pendingRecordingError = null;
    const el = $('rec-error');
    if (el) {
      const raw = String(message || '');
      const needsNorm =
        (typeof parseGuiError === 'function' && !!parseGuiError(raw)) ||
        (typeof hasLeakyRawError === 'function' && hasLeakyRawError(raw));
      el.textContent = needsNorm ? errorText(raw, 'record') : raw;
      show(el);
    }
    void refresh({ force: true });
  }

  window.MeshHarborRecordings = { fmtDuration, describeEnding, describeLast, render, refresh, showError };
})();
