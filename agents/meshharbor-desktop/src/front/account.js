// SPDX-License-Identifier: MPL-2.0
/* Account data lives in an unprivileged embedded server window, not agent IPC. */
(function () {
  'use strict';
  const R = window.MeshHarbor;
  const t = (key, params, fallback) =>
    window.MeshHarborI18n ? window.MeshHarborI18n.t(key, params) : fallback;
  const choices = [
    ['account-devices', 'devices'],
    ['account-received', 'received'],
    ['account-sent', 'sent'],
  ];
  let busy = false;
  let opEpoch = 0;

  function clearError() {
    const error = R.$('account-error');
    if (error) {
      error.hidden = true;
      error.textContent = '';
    }
  }

  function epochNow() {
    return R.get ? (R.get('authEpoch') || 0) : 0;
  }

  function isSignedInNow() {
    if (typeof R.appMode === 'function') return R.appMode() === 'signedIn';
    if (typeof R.isPersonalSignedIn === 'function') return !!R.isPersonalSignedIn();
    return true;
  }

  function resetAccountView() {
    opEpoch += 1;
    busy = false;
    choices.forEach(([key]) => {
      const el = R.$(key);
      if (el) el.disabled = false;
    });
    clearError();
  }

  if (R.on) {
    R.on('identityReset', resetAccountView);
  }
  document.addEventListener('meshharbor:view', clearError);

  choices.forEach(([id, section]) => {
    const button = R.$(id);
    if (!button) return;
    button.addEventListener('click', async () => {
      if (busy || !isSignedInNow()) return;
      const epoch = epochNow();
      const myOp = ++opEpoch;
      busy = true;
      choices.forEach(([key]) => {
        const el = R.$(key);
        if (el) el.disabled = true;
      });
      clearError();
      try {
        await R.invoke('cmd_open_account', { section });
      } catch (e) {
        if (!isSignedInNow() || epoch !== epochNow() || myOp !== opEpoch) return;
        const error = R.$('account-error');
        if (error) {
          const detail =
            e && typeof e === 'object' && 'message' in e
              ? String(e.message || '').trim()
              : String(e || '').trim();
          const useNormalized =
            typeof R.formatGuiError === 'function' &&
            ((typeof R.parseGuiError === 'function' && !!R.parseGuiError(e)) ||
              (typeof R.hasLeakyRawError === 'function' && R.hasLeakyRawError(detail)));
          if (useNormalized) {
            error.textContent = R.formatGuiError(e, 'open_account');
          } else {
            error.textContent = detail
              ? t(
                  'acc.openErrorDetail',
                  { err: detail },
                  'Cannot open the account centre: ' + detail,
                )
              : t(
                  'acc.openError',
                  null,
                  'Cannot open the account centre. Check this device’s server URL and try again.',
                );
          }
          error.hidden = false;
        }
      } finally {
        if (epoch !== epochNow() || myOp !== opEpoch) return;
        busy = false;
        choices.forEach(([key]) => {
          const el = R.$(key);
          if (el) el.disabled = false;
        });
      }
    });
  });
})();
