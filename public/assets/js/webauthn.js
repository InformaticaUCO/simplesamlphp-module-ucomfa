(function () {
  'use strict';

  const messages = JSON.parse(document.getElementById('ucomfa-messages')?.textContent || '{}');

  function t(msg) {
    return messages[msg] || msg;
  }

  function base64urlToBuffer(base64url) {
    const padding = '='.repeat((4 - (base64url.length % 4)) % 4);
    const base64 = (base64url + padding).replace(/-/g, '+').replace(/_/g, '/');
    const raw = window.atob(base64);
    const buffer = new Uint8Array(raw.length);
    for (let i = 0; i < raw.length; i++) {
      buffer[i] = raw.charCodeAt(i);
    }
    return buffer.buffer;
  }

  function bufferToBase64url(buffer) {
    const bytes = new Uint8Array(buffer);
    let binary = '';
    for (let i = 0; i < bytes.byteLength; i++) {
      binary += String.fromCharCode(bytes[i]);
    }
    return window.btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  function serializeCreationCredential(cred) {
    return {
      id: cred.id,
      rawId: bufferToBase64url(cred.rawId),
      type: cred.type,
      response: {
        clientDataJSON: bufferToBase64url(cred.response.clientDataJSON),
        attestationObject: bufferToBase64url(cred.response.attestationObject),
        transports: typeof cred.response.getTransports === 'function' ? cred.response.getTransports() : [],
      },
    };
  }

  function serializeAssertionCredential(cred) {
    const response = {
      clientDataJSON: bufferToBase64url(cred.response.clientDataJSON),
      authenticatorData: bufferToBase64url(cred.response.authenticatorData),
      signature: bufferToBase64url(cred.response.signature),
    };
    if (cred.response.userHandle) {
      response.userHandle = bufferToBase64url(cred.response.userHandle);
    }
    return {
      id: cred.id,
      rawId: bufferToBase64url(cred.rawId),
      type: cred.type,
      response: response,
    };
  }

  function prepareAssertionOptions(options) {
    options.challenge = base64urlToBuffer(options.challenge);
    if (Array.isArray(options.allowCredentials)) {
      options.allowCredentials = options.allowCredentials.map((c) => ({
        ...c,
        id: base64urlToBuffer(c.id),
      }));
    }
    return options;
  }

  async function postJson(url, csrfToken, payload, signal) {
    const res = await fetch(url, {
      method: 'POST',
      credentials: 'same-origin',
      headers: {
        'Accept': 'application/json',
        'Content-Type': 'application/json',
        'X-CSRF-Token': csrfToken,
      },
      body: JSON.stringify(payload || {}),
      signal,
    });
    const data = await res.json().catch(() => ({}));
    if (signal?.aborted) throw new DOMException('Aborted', 'AbortError');
    if (!res.ok) {
      throw Object.assign(new Error(data.error || 'WebAuthn request failed'), { status: res.status });
    }
    return data;
  }

  function setStatus(el, msg, isError) {
    if (!el) return;
    el.textContent = msg;
    el.className = isError ? 'message-box error' : 'message-box info';
    el.hidden = !msg;
  }

  function showError(el, err, fallback) {
    // Browser errors (DOMException, TypeError) only carry the browser's own English text
    setStatus(el, t(err.name === 'Error' && err.message ? err.message : fallback), true);
  }

  function setupRecoveryCodeActions(listEl, copyBtn, downloadBtn, printBtn, uid, org) {
    if (!listEl) return;

    if (copyBtn) {
      const originalLabel = copyBtn.textContent;
      copyBtn.addEventListener('click', async () => {
        const rawCodes = listEl.dataset.codes || '';
        if (!rawCodes) return;
        try {
          await navigator.clipboard.writeText(rawCodes);
          copyBtn.textContent = copyBtn.dataset.copiedLabel || 'Copied!';
          setTimeout(() => {
            copyBtn.textContent = originalLabel;
          }, 2000);
        } catch (_err) {
          // Ignore clipboard permission errors
        }
      });
    }

    if (downloadBtn) {
      downloadBtn.addEventListener('click', () => {
        const rawCodes = listEl.dataset.codes || '';
        if (!rawCodes) return;
        const targetUid = uid || downloadBtn.dataset.uid || 'user';
        const targetOrg = org || downloadBtn.dataset.organization || 'SimpleSAMLphp';
        const content = [
          targetOrg + ' - ' + t('MFA Recovery Codes'),
          t('Account') + ': ' + targetUid,
          t('Generated') + ': ' + new Date().toISOString(),
          '',
          rawCodes,
          '',
        ].join('\n');
        const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
        const url = URL.createObjectURL(blob);
        const link = document.createElement('a');
        link.href = url;
        link.download = 'mfa-recovery-codes-' + targetUid.replace(/[^A-Za-z0-9_-]/g, '_') + '.txt';
        document.body.appendChild(link);
        link.click();
        document.body.removeChild(link);
        URL.revokeObjectURL(url);
      });
    }

    if (printBtn) {
      printBtn.addEventListener('click', () => window.print());
    }
  }

  function initRecoveryCodeActions() {
    const listEl = document.getElementById('ucomfa-recovery-codes-list');
    if (!listEl || !listEl.dataset.codes) return;

    const downloadBtn = document.getElementById('ucomfa-download-codes');
    setupRecoveryCodeActions(
      listEl,
      document.getElementById('ucomfa-copy-codes'),
      downloadBtn,
      document.getElementById('ucomfa-print-codes'),
      downloadBtn ? downloadBtn.dataset.uid : '',
      downloadBtn ? downloadBtn.dataset.organization : '',
    );
  }

  function initTotpAutoSubmit() {
    const inputs = document.querySelectorAll('[data-totp-autosubmit="1"]');
    inputs.forEach((input) => {
      input.addEventListener('input', () => {
        const code = input.value.trim();
        if (!/^\d{6}$/.test(code)) {
          input.dataset.submitting = '0';
          return;
        }
        if (input.dataset.submitting === '1') return;

        const form = input.form || input.closest('form');
        if (!form) return;
        input.dataset.submitting = '1';
        form.requestSubmit();
      });
    });
  }

  function initBackButtons() {
    document.querySelectorAll('[data-ucomfa-back="1"]').forEach((btn) => {
      btn.addEventListener('click', () => {
        window.history.back();
      });
    });
  }

  function initVerifyTabs() {
    const triggers = document.querySelectorAll('[data-ucomfa-tab]');
    const panels = document.querySelectorAll('[data-ucomfa-panel]');
    if (!triggers.length || !panels.length) return;

    function syncLinkButtons(activeTarget) {
      triggers.forEach((t) => {
        if (t.classList.contains('ucomfa-tab')) {
          t.classList.toggle('is-active', t.getAttribute('data-ucomfa-tab') === activeTarget);
        }
        if (t.classList.contains('ucomfa-link-btn')) {
          t.hidden = t.getAttribute('data-ucomfa-tab') === activeTarget;
        }
      });
    }

    function activatePanel(target) {
      syncLinkButtons(target);
      panels.forEach((p) => {
        p.hidden = p.getAttribute('data-ucomfa-panel') !== target;
      });
      if (target === 'recovery') {
        const recoveryInput = document.getElementById('ucomfa-recovery-code');
        if (recoveryInput) recoveryInput.focus();
      } else if (target === 'totp') {
        const totpInput = document.getElementById('ucomfa-totp-code');
        if (totpInput) totpInput.focus();
      } else if (target === 'passkey') {
        const passkeyBtn = document.getElementById('ucomfa-auth-passkey');
        if (passkeyBtn) passkeyBtn.focus();
      }
    }

    const visiblePanel = Array.from(panels).find((p) => !p.hidden);
    if (visiblePanel) {
      syncLinkButtons(visiblePanel.getAttribute('data-ucomfa-panel') || '');
    }

    triggers.forEach((tab) => {
      tab.addEventListener('click', () => {
        const target = tab.getAttribute('data-ucomfa-tab');
        if (target) {
          activatePanel(target);
        }
      });
    });
  }

  function initPasskeyNeeded() {
    const warning = document.getElementById('ucomfa-passkey-needed');
    if (warning) warning.hidden = Boolean(window.PublicKeyCredential);
  }

  function initPasskeyAuth() {
    const btn = document.getElementById('ucomfa-auth-passkey');
    if (!btn) return;
    const statusEl = document.getElementById('ucomfa-auth-status');

    btn.addEventListener('click', async () => {
      if (!window.PublicKeyCredential) {
        setStatus(statusEl, t('WebAuthn is not supported by this browser.'), true);
        return;
      }
      const optionsUrl = btn.dataset.optionsUrl;
      const verifyUrl = btn.dataset.verifyUrl;
      const csrfToken = btn.dataset.csrfToken;
      const stateId = btn.dataset.stateId || '';
      const authStateId = btn.dataset.authStateId || '';
      const rememberEl = document.getElementById('ucomfa-passkey-remember');

      try {
        btn.disabled = true;
        setStatus(statusEl, t('Waiting for Passkey verification...'), false);
        const optionsPayload = authStateId ? { authStateId } : { stateId };
        const options = prepareAssertionOptions(await postJson(optionsUrl, csrfToken, optionsPayload));

        const assertion = await navigator.credentials.get({ publicKey: options });
        if (!assertion) {
          throw new Error('No assertion was returned.');
        }

        const verifyPayload = {
          ...(authStateId ? { authStateId } : { stateId }),
          rememberDevice: rememberEl ? rememberEl.checked : false,
          credential: serializeAssertionCredential(assertion),
        };
        const result = await postJson(verifyUrl, csrfToken, verifyPayload);
        window.location.assign(result.redirectUrl);
      } catch (err) {
        showError(statusEl, err, 'Passkey verification failed.');
        btn.disabled = false;
      }
    });

    if (btn.dataset.autoTrigger === '1' && window.PublicKeyCredential) {
      btn.click();
    }
  }

  function initLoginPage() {
    const btn = document.getElementById('ucomfa-login-passkey');
    if (!btn || !window.PublicKeyCredential) return;
    const statusEl = document.getElementById('ucomfa-login-status');
    const { optionsUrl, verifyUrl, csrfToken, authStateId } = btn.dataset;
    const passwordForm = document.querySelector('input[name="password"]')?.form;
    const OPTIONS_LIMIT_MS = 15 * 1000;
    // It may have to look the user up in a slow directory
    const VERIFY_LIMIT_MS = 30 * 1000;
    // The server forgets the challenge after 5 minutes
    const RENEW_MS = 4 * 60 * 1000;
    // Nobody cancels faster: it is the browser that refuses, e.g. in a background tab
    const FASTEST_CANCEL_MS = 1000;

    let canSuggest = false;
    let current = null;
    let renewTimer = 0;
    let renewAt = Infinity;
    let askedAt = 0;

    async function post(url, payload, limitMs, signal) {
      const request = new AbortController();
      const abort = () => request.abort();
      const timer = setTimeout(abort, limitMs);
      signal.addEventListener('abort', abort);
      try {
        return await postJson(url, csrfToken, { authStateId, ...payload }, request.signal);
      } finally {
        clearTimeout(timer);
        signal.removeEventListener('abort', abort);
      }
    }

    function setPasswordBlocked(blocked) {
      for (const element of passwordForm?.elements ?? []) {
        if (element.type === 'submit') element.disabled = blocked;
      }
    }

    function cancelRenewal() {
      clearTimeout(renewTimer);
      renewAt = Infinity;
    }

    /** Suggests again after RENEW_MS, or when the user returns to the page once dueInMs have passed. */
    function suggestLater(dueInMs) {
      cancelRenewal();
      renewAt = Date.now() + dueInMs;
      renewTimer = setTimeout(suggest, RENEW_MS);
    }

    function start() {
      cancelRenewal();
      current?.abort();
      current = new AbortController();
      return current.signal;
    }

    async function askForPasskey(signal, mediation) {
      const options = prepareAssertionOptions(await post(optionsUrl, {}, OPTIONS_LIMIT_MS, signal));
      if (mediation) suggestLater(RENEW_MS);
      askedAt = Date.now();
      const assertion = await navigator.credentials.get({
        publicKey: options,
        signal,
        ...(mediation ? { mediation } : {}),
      });
      if (!assertion) {
        throw new Error('No assertion was returned.');
      }
      return assertion;
    }

    async function signIn(assertion, signal) {
      cancelRenewal();
      btn.disabled = true;
      setPasswordBlocked(true);
      setStatus(statusEl, t('Waiting for Passkey verification...'), false);
      const credential = serializeAssertionCredential(assertion);
      const result = await post(verifyUrl, { credential }, VERIFY_LIMIT_MS, signal);
      window.location.assign(result.redirectUrl);
    }

    function release() {
      btn.disabled = false;
      setPasswordBlocked(false);
    }

    function fail(err) {
      showError(statusEl, err, 'Passkey verification failed.');
      release();
      suggest();
    }

    async function suggest() {
      if (!canSuggest || btn.disabled) return;
      const signal = start();
      let assertion;
      try {
        assertion = await askForPasskey(signal, 'conditional');
      } catch (err) {
        if (signal.aborted) return;
        if (err.name === 'NotAllowedError' && Date.now() - askedAt >= FASTEST_CANCEL_MS) {
          suggest();
        } else if (err.status >= 400 && err.status < 500) {
          // The login has expired
          cancelRenewal();
        } else {
          suggestLater(0);
        }
        return;
      }
      if (signal.aborted) return;
      signIn(assertion, signal).catch((err) => {
        if (!signal.aborted) fail(err);
      });
    }

    // Timers stop while the computer sleeps, and browsers may refuse a suggestion in the background
    function resume() {
      if (document.visibilityState === 'visible' && Date.now() >= renewAt) suggest();
    }

    btn.addEventListener('click', async () => {
      btn.disabled = true;
      setStatus(statusEl, t('Waiting for Passkey verification...'), false);
      const signal = start();
      try {
        await signIn(await askForPasskey(signal), signal);
      } catch (err) {
        if (signal.aborted) return;
        fail(err);
        btn.focus();
      }
    });
    document.addEventListener('visibilitychange', resume);
    window.addEventListener('focus', resume);
    window.addEventListener('online', resume);
    window.addEventListener('pageshow', (e) => {
      if (!e.persisted) return;
      start();
      release();
      setStatus(statusEl, '', false);
      suggest();
    });

    // Firefox remembers what was disabled when the page is reloaded
    release();
    btn.hidden = false;
    if (typeof PublicKeyCredential.isConditionalMediationAvailable === 'function') {
      PublicKeyCredential.isConditionalMediationAvailable().then((available) => {
        canSuggest = available;
        suggest();
      }).catch(() => {});
    }
  }

  function createPortalContext() {
    const portalEl = document.getElementById('ucomfa-portal');
    if (!portalEl) return null;

    let reauthValid = portalEl.dataset.reauthValid === '1';
    const csrfToken = portalEl.dataset.csrfToken || '';
    const confirmDialog = document.getElementById('ucomfa-confirm-dialog');
    const confirmMsgEl = document.getElementById('ucomfa-confirm-message');
    const confirmAcceptBtn = document.getElementById('ucomfa-confirm-accept');

    const reauthDialog = document.getElementById('ucomfa-reauth-dialog');
    const reauthStatus = document.getElementById('ucomfa-reauth-status');
    const reauthPasskeyBtn = document.getElementById('ucomfa-reauth-passkey');
    const reauthTotpForm = document.getElementById('ucomfa-reauth-totp-form');
    const reauthTotpInput = document.getElementById('ucomfa-reauth-totp-code');

    const codesDialog = document.getElementById('ucomfa-codes-dialog');
    const codesBanner = document.getElementById('ucomfa-codes-modal-banner');
    const codesListEl = document.getElementById('ucomfa-modal-codes-list');
    const codesDoneBtn = document.getElementById('ucomfa-codes-done-btn');

    if (codesListEl) {
      setupRecoveryCodeActions(
        codesListEl,
        document.getElementById('ucomfa-modal-copy-codes'),
        document.getElementById('ucomfa-modal-download-codes'),
        document.getElementById('ucomfa-modal-print-codes'),
        portalEl.dataset.uid || '',
        portalEl.dataset.organization || '',
      );
    }

    if (codesDoneBtn && codesDialog) {
      codesDoneBtn.addEventListener('click', (e) => {
        if (codesDoneBtn.dataset.closeOnly === '1') {
          e.preventDefault();
          codesDialog.close();
        }
      });
    }

    function markReauthValid() {
      reauthValid = true;
      portalEl.dataset.reauthValid = '1';
      document.querySelectorAll('.ucomfa-reauth-banner').forEach((el) => {
        el.hidden = true;
      });
    }

    function openCodesModal(codes, isInitial, redirectUrl) {
      if (!codesDialog || !codesListEl) return false;

      codesListEl.dataset.codes = codes.join('\n');
      codesListEl.textContent = '';
      codes.forEach((code) => {
        const item = document.createElement('div');
        item.className = 'ucomfa-code-item';
        item.textContent = code;
        codesListEl.appendChild(item);
      });

      if (codesBanner) {
        codesBanner.textContent = isInitial
          ? (codesBanner.dataset.initialText || codesBanner.textContent)
          : (codesBanner.dataset.regeneratedText || codesBanner.textContent);
      }

      if (codesDoneBtn) {
        if (!isInitial && !redirectUrl) {
          codesDoneBtn.dataset.closeOnly = '1';
        } else {
          codesDoneBtn.href = redirectUrl || portalEl.dataset.portalUrl || window.location.href;
          codesDoneBtn.dataset.closeOnly = '0';
        }
      }

      codesDialog.showModal();
      return true;
    }

    function confirmAction(message) {
      if (!message) return Promise.resolve(true);
      confirmMsgEl.textContent = message;
      return new Promise((resolve) => {
        const ac = new AbortController();
        const finish = (accepted) => {
          ac.abort();
          if (confirmDialog.open) {
            confirmDialog.close();
          }
          resolve(accepted);
        };

        confirmAcceptBtn.addEventListener('click', () => finish(true), { signal: ac.signal });
        confirmDialog.querySelectorAll('[data-dialog-cancel]').forEach((btn) => {
          btn.addEventListener('click', () => finish(false), { signal: ac.signal });
        });
        confirmDialog.addEventListener('cancel', (e) => {
          e.preventDefault();
          finish(false);
        }, { signal: ac.signal });

        confirmDialog.showModal();
      });
    }

    async function runPasskeyReauth() {
      if (!window.PublicKeyCredential) {
        throw new Error('WebAuthn is not supported by this browser.');
      }
      const optionsUrl = portalEl.dataset.reauthWebauthnOptionsUrl;
      const verifyUrl = portalEl.dataset.reauthWebauthnVerifyUrl;
      const options = prepareAssertionOptions(await postJson(optionsUrl, csrfToken, {}));
      const assertion = await navigator.credentials.get({ publicKey: options });
      if (!assertion) {
        throw new Error('No assertion was returned.');
      }
      await postJson(verifyUrl, csrfToken, {
        credential: serializeAssertionCredential(assertion),
      });
      markReauthValid();
      return true;
    }

    async function ensureReauth() {
      if (reauthValid) return true;

      const hasPasskey = portalEl.dataset.hasPasskey === '1';
      const hasTotp = portalEl.dataset.hasTotp === '1';
      setStatus(reauthStatus, '', false);

      if (hasPasskey && !hasTotp) {
        try {
          return await runPasskeyReauth();
        } catch (err) {
          showError(reauthStatus, err, 'Passkey verification failed.');
        }
      }

      if (reauthTotpInput) {
        reauthTotpInput.value = '';
        reauthTotpInput.dataset.submitting = '0';
      }

      return new Promise((resolve) => {
        const ac = new AbortController();
        const finish = (verified) => {
          ac.abort();
          if (reauthDialog.open) {
            reauthDialog.close();
          }
          resolve(verified);
        };

        if (reauthPasskeyBtn) {
          reauthPasskeyBtn.disabled = false;
          reauthPasskeyBtn.addEventListener('click', async () => {
            try {
              reauthPasskeyBtn.disabled = true;
              setStatus(reauthStatus, t('Waiting for Passkey verification...'), false);
              await runPasskeyReauth();
              finish(true);
            } catch (err) {
              showError(reauthStatus, err, 'Passkey verification failed.');
              reauthPasskeyBtn.disabled = false;
            }
          }, { signal: ac.signal });
        }

        if (reauthTotpForm && reauthTotpInput) {
          reauthTotpForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            const code = reauthTotpInput.value.trim();
            if (!code) return;
            try {
              setStatus(reauthStatus, '', false);
              await postJson(portalEl.dataset.reauthTotpVerifyUrl, csrfToken, { code: code });
              markReauthValid();
              finish(true);
            } catch (err) {
              showError(reauthStatus, err, 'Invalid verification code.');
              reauthTotpInput.dataset.submitting = '0';
              reauthTotpInput.focus();
            }
          }, { signal: ac.signal });
        }

        reauthDialog.querySelectorAll('[data-dialog-cancel]').forEach((btn) => {
          btn.addEventListener('click', () => finish(false), { signal: ac.signal });
        });
        reauthDialog.addEventListener('cancel', (e) => {
          e.preventDefault();
          finish(false);
        }, { signal: ac.signal });

        reauthDialog.showModal();
        if (reauthTotpInput) {
          reauthTotpInput.focus();
        } else if (reauthPasskeyBtn) {
          reauthPasskeyBtn.focus();
        }
      });
    }

    return {
      portalEl,
      csrfToken,
      markReauthValid,
      openCodesModal,
      confirmAction,
      ensureReauth,
    };
  }

  function initPasskeyRegister(portalCtx) {
    const btn = document.getElementById('ucomfa-register-passkey');
    if (!btn) return;
    const statusEl = document.getElementById('ucomfa-register-status');
    const labelInput = document.getElementById('ucomfa-passkey-label');

    btn.addEventListener('click', async () => {
      if (!window.PublicKeyCredential) {
        setStatus(statusEl, t('WebAuthn is not supported by this browser.'), true);
        return;
      }
      if (portalCtx && !(await portalCtx.ensureReauth())) return;
      const optionsUrl = btn.dataset.optionsUrl;
      const verifyUrl = btn.dataset.verifyUrl;
      const csrfToken = btn.dataset.csrfToken;
      const login = btn.dataset.stateId ? { stateId: btn.dataset.stateId } : {};
      const label = labelInput ? labelInput.value.trim() : '';

      try {
        btn.disabled = true;
        setStatus(statusEl, t('Waiting for Passkey / security key...'), false);
        const options = await postJson(optionsUrl, csrfToken, login);
        options.challenge = base64urlToBuffer(options.challenge);
        options.user.id = base64urlToBuffer(options.user.id);
        if (Array.isArray(options.excludeCredentials)) {
          options.excludeCredentials = options.excludeCredentials.map((c) => ({
            ...c,
            id: base64urlToBuffer(c.id),
          }));
        }

        const cred = await navigator.credentials.create({ publicKey: options });
        if (!cred) {
          throw new Error('No credential was returned.');
        }

        const result = await postJson(verifyUrl, csrfToken, {
          ...login,
          label: label,
          credential: serializeCreationCredential(cred),
        });

        if (portalCtx && Array.isArray(result.recoveryCodes) && result.recoveryCodes.length > 0) {
          portalCtx.markReauthValid();
          setStatus(statusEl, '', false);
          if (portalCtx.openCodesModal(result.recoveryCodes, true, '')) {
            btn.disabled = false;
            return;
          }
        }

        window.location.assign(result.redirectUrl || window.location.href);
      } catch (err) {
        showError(statusEl, err, 'Passkey registration failed.');
        btn.disabled = false;
      }
    });
  }

  function initPortalActions(portalCtx) {
    if (!portalCtx) return;

    const forms = portalCtx.portalEl.querySelectorAll('form[data-confirm], form[data-requires-reauth]');
    forms.forEach((form) => {
      form.addEventListener('submit', async (e) => {
        if (form.dataset.bypass === '1') return;
        e.preventDefault();

        const confirmMsg = form.dataset.confirm || '';
        if (confirmMsg) {
          const accepted = await portalCtx.confirmAction(confirmMsg);
          if (!accepted) return;
        }

        if (form.dataset.requiresReauth === '1') {
          const authed = await portalCtx.ensureReauth();
          if (!authed) return;
        }

        form.dataset.bypass = '1';
        form.submit();
      });
    });
  }

  function initTotpModal(portalCtx) {
    if (!portalCtx) return;

    const totpDialog = document.getElementById('ucomfa-totp-dialog');
    const modalStatus = document.getElementById('ucomfa-totp-modal-status');
    const qrEl = document.getElementById('ucomfa-totp-modal-qr');
    const secretEl = document.getElementById('ucomfa-totp-modal-secret');
    const form = document.getElementById('ucomfa-totp-modal-form');
    const codeInput = document.getElementById('ucomfa-totp-modal-code');
    if (!totpDialog || !form || !codeInput) return;

    let currentSetupUrl = '';
    let currentCsrfToken = portalCtx.csrfToken;

    totpDialog.querySelectorAll('[data-dialog-cancel]').forEach((btn) => {
      btn.addEventListener('click', () => {
        if (totpDialog.open) totpDialog.close();
      });
    });

    document.querySelectorAll('[data-open-totp-modal="1"]').forEach((trigger) => {
      trigger.addEventListener('click', async (e) => {
        const setupUrl = trigger.dataset.totpSetupUrl || trigger.getAttribute('href') || '';
        if (!setupUrl) return;

        e.preventDefault();
        if (!(await portalCtx.ensureReauth())) return;
        try {
          const res = await fetch(setupUrl, {
            headers: { 'Accept': 'application/json' },
            credentials: 'same-origin',
          });
          if (!res.ok) throw new Error('Failed to load TOTP setup');
          const data = await res.json();

          currentSetupUrl = setupUrl;
          currentCsrfToken = data.csrfToken || portalCtx.csrfToken;
          if (qrEl) qrEl.innerHTML = data.qrSvg || '';
          if (secretEl) secretEl.textContent = data.secret || '';
          setStatus(modalStatus, '', false);
          codeInput.value = '';
          codeInput.dataset.submitting = '0';

          totpDialog.showModal();
          codeInput.focus();
        } catch (_err) {
          window.location.assign(setupUrl);
        }
      });
    });

    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      if (!currentSetupUrl) return;
      const code = codeInput.value.trim();
      if (!code) return;

      try {
        setStatus(modalStatus, '', false);
        const data = await postJson(currentSetupUrl, currentCsrfToken, {
          code: code,
        });
        totpDialog.close();
        portalCtx.markReauthValid();

        if (Array.isArray(data.recoveryCodes) && data.recoveryCodes.length > 0) {
          if (portalCtx.openCodesModal(data.recoveryCodes, true, data.redirectUrl || '')) {
            return;
          }
        }
        window.location.assign(data.redirectUrl || window.location.href);
      } catch (err) {
        showError(modalStatus, err, 'Invalid verification code.');
        codeInput.dataset.submitting = '0';
        codeInput.focus();
      }
    });
  }

  function initRegenerateCodes(portalCtx) {
    if (!portalCtx) return;

    const btn = document.getElementById('ucomfa-regenerate-codes-btn');
    if (!btn) return;
    const statusEl = document.getElementById('ucomfa-codes-status');
    const countEl = document.getElementById('ucomfa-unused-codes-count');

    btn.addEventListener('click', async () => {
      const confirmMsg = btn.dataset.confirm || '';
      if (confirmMsg) {
        const accepted = await portalCtx.confirmAction(confirmMsg);
        if (!accepted) return;
      }

      if (btn.dataset.requiresReauth === '1') {
        const authed = await portalCtx.ensureReauth();
        if (!authed) return;
      }

      const url = btn.dataset.url || '';
      if (!url) return;

      try {
        btn.disabled = true;
        setStatus(statusEl, '', false);
        const data = await postJson(url, portalCtx.csrfToken, {});
        if (countEl && typeof data.unusedCount === 'number') {
          countEl.textContent = String(data.unusedCount);
        }
        if (Array.isArray(data.codes) && data.codes.length > 0) {
          portalCtx.openCodesModal(data.codes, false, '');
        }
      } catch (err) {
        showError(statusEl, err, 'Failed to generate recovery codes.');
      } finally {
        btn.disabled = false;
      }
    });
  }

  document.addEventListener('DOMContentLoaded', () => {
    const portalCtx = createPortalContext();
    initVerifyTabs();
    initBackButtons();
    initTotpAutoSubmit();
    initPasskeyNeeded();
    initPasskeyRegister(portalCtx);
    initPasskeyAuth();
    initLoginPage();
    initRecoveryCodeActions();
    initPortalActions(portalCtx);
    initTotpModal(portalCtx);
    initRegenerateCodes(portalCtx);
  });
})();
