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

  function clearError() {
    const error = R.$('account-error');
    if (error) {
      error.hidden = true;
      error.textContent = '';
    }
  }

  if (R.on) {
    R.on('identityReset', clearError);
  }
  document.addEventListener('meshharbor:view', clearError);

  choices.forEach(([id, section]) => {
    const button = R.$(id);
    if (!button) return;
    button.addEventListener('click', async () => {
      if (busy) return;
      if (R.isPersonalSignedIn && !R.isPersonalSignedIn()) return;
      busy = true;
      choices.forEach(([key]) => {
        const el = R.$(key);
        if (el) el.disabled = true;
      });
      clearError();
      try {
        await R.invoke('cmd_open_account', { section });
      } catch (e) {
        const error = R.$('account-error');
        if (error) {
          const detail =
            e && typeof e === 'object' && 'message' in e
              ? String(e.message || '').trim()
              : String(e || '').trim();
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
          error.hidden = false;
        }
      } finally {
        busy = false;
        choices.forEach(([key]) => {
          const el = R.$(key);
          if (el) el.disabled = false;
        });
      }
    });
  });
})();
