(function () {
  'use strict';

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

  async function postJson(url, csrfToken, payload) {
    const res = await fetch(url, {
      method: 'POST',
      credentials: 'same-origin',
      headers: {
        'Accept': 'application/json',
        'Content-Type': 'application/json',
        'X-CSRF-Token': csrfToken,
      },
      body: JSON.stringify(payload || {}),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(data.error || 'WebAuthn request failed');
    }
    return data;
  }

  function setStatus(el, msg, isError) {
    if (!el) return;
    el.textContent = msg;
    el.className = isError ? 'message-box error' : 'message-box info';
    el.hidden = !msg;
  }

  function detectDefaultDeviceLabel() {
    const ua = navigator.userAgent || '';
    let browser = '';
    if (/Edg\//.test(ua)) {
      browser = 'Edge';
    } else if (/OPR\/|Opera/.test(ua)) {
      browser = 'Opera';
    } else if (/Firefox\//.test(ua)) {
      browser = 'Firefox';
    } else if (/Chrome\/|CriOS\//.test(ua)) {
      browser = 'Chrome';
    } else if (/Safari\//.test(ua)) {
      browser = 'Safari';
    }

    let os = '';
    if (/iPhone/.test(ua)) {
      os = 'iPhone';
    } else if (/iPad/.test(ua)) {
      os = 'iPad';
    } else if (/Android/.test(ua)) {
      os = 'Android';
    } else if (/Windows/.test(ua)) {
      os = 'Windows';
    } else if (/Macintosh|Mac OS X/.test(ua)) {
      os = 'macOS';
    } else if (/Linux/.test(ua)) {
      os = 'Linux';
    }

    if (browser && os) {
      return browser + ' / ' + os;
    }
    return browser || os || 'Passkey';
  }

  function setupRecoveryCodeActions(listEl, copyBtn, downloadBtn, printBtn, uid, org) {
    if (!listEl) return;

    if (copyBtn) {
      const originalLabel = copyBtn.textContent;
      copyBtn.addEventListener('click', async () => {
        const rawCodes = listEl.dataset.codes || '';
        if (!rawCodes) return;
        try {
          if (navigator.clipboard && navigator.clipboard.writeText) {
            await navigator.clipboard.writeText(rawCodes);
          } else {
            const ta = document.createElement('textarea');
            ta.value = rawCodes;
            ta.style.position = 'fixed';
            ta.style.opacity = '0';
            document.body.appendChild(ta);
            ta.select();
            document.execCommand('copy');
            document.body.removeChild(ta);
          }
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
          targetOrg + ' - MFA Recovery Codes',
          'Account: ' + targetUid,
          'Generated: ' + new Date().toISOString(),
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
        if (typeof form.requestSubmit === 'function') {
          form.requestSubmit();
        } else {
          form.submit();
        }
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

  function initPasskeyAuth() {
    const btn = document.getElementById('ucomfa-auth-passkey');
    if (!btn) return;
    const statusEl = document.getElementById('ucomfa-auth-status');

    btn.addEventListener('click', async () => {
      if (!window.PublicKeyCredential) {
        setStatus(statusEl, 'WebAuthn is not supported by this browser.', true);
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
        setStatus(statusEl, 'Waiting for Passkey verification...', false);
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
        setStatus(statusEl, err.message || 'Passkey verification failed.', true);
        btn.disabled = false;
      }
    });

    if (btn.dataset.autoTrigger === '1' && window.PublicKeyCredential) {
      btn.click();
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
        const returnVerifyUrl = portalEl.dataset.returnVerifyUrl || '';
        const portalUrl = portalEl.dataset.portalUrl || '';
        if (!isInitial && !redirectUrl) {
          codesDoneBtn.textContent = codesDoneBtn.dataset.savedLabel || codesDoneBtn.textContent;
          codesDoneBtn.dataset.closeOnly = '1';
        } else {
          const targetUrl = redirectUrl || returnVerifyUrl || portalUrl || window.location.href;
          codesDoneBtn.href = targetUrl;
          codesDoneBtn.dataset.closeOnly = '0';
          const isVerify = Boolean(returnVerifyUrl && targetUrl === returnVerifyUrl) || targetUrl.indexOf('/verify') !== -1;
          codesDoneBtn.textContent = isVerify
            ? (codesDoneBtn.dataset.continueLabel || codesDoneBtn.textContent)
            : (codesDoneBtn.dataset.savedLabel || codesDoneBtn.textContent);
        }
      }

      if (typeof codesDialog.showModal === 'function') {
        codesDialog.showModal();
        return true;
      }
      return false;
    }

    function confirmAction(message) {
      if (!message) return Promise.resolve(true);
      if (!confirmDialog || typeof confirmDialog.showModal !== 'function' || !confirmMsgEl || !confirmAcceptBtn) {
        return Promise.resolve(window.confirm(message));
      }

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
      if (!reauthDialog || typeof reauthDialog.showModal !== 'function') {
        return false;
      }

      const hasPasskey = portalEl.dataset.hasPasskey === '1';
      const hasTotp = portalEl.dataset.hasTotp === '1';
      setStatus(reauthStatus, '', false);

      if (hasPasskey && !hasTotp) {
        try {
          return await runPasskeyReauth();
        } catch (err) {
          setStatus(reauthStatus, err.message || 'Passkey verification failed.', true);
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
              setStatus(reauthStatus, 'Waiting for Passkey verification...', false);
              await runPasskeyReauth();
              finish(true);
            } catch (err) {
              setStatus(reauthStatus, err.message || 'Passkey verification failed.', true);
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
              setStatus(reauthStatus, err.message || 'Invalid verification code.', true);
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
        setStatus(statusEl, 'WebAuthn is not supported by this browser.', true);
        return;
      }
      const optionsUrl = btn.dataset.optionsUrl;
      const verifyUrl = btn.dataset.verifyUrl;
      const csrfToken = btn.dataset.csrfToken;
      const rawLabel = labelInput ? labelInput.value.trim() : '';
      const label = rawLabel || detectDefaultDeviceLabel();

      try {
        btn.disabled = true;
        setStatus(statusEl, 'Waiting for Passkey / security key...', false);
        const options = await postJson(optionsUrl, csrfToken, {});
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
          label: label,
          credential: serializeCreationCredential(cred),
        });

        if (portalCtx && Array.isArray(result.recoveryCodes) && result.recoveryCodes.length > 0) {
          portalCtx.markReauthValid();
          setStatus(statusEl, '', false);
          if (portalCtx.openCodesModal(result.recoveryCodes, true, result.returnVerifyUrl || '')) {
            btn.disabled = false;
            return;
          }
        }

        window.location.assign(result.returnVerifyUrl || result.redirectUrl || window.location.href);
      } catch (err) {
        setStatus(statusEl, err.message || 'Passkey registration failed.', true);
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
        if (!setupUrl || typeof totpDialog.showModal !== 'function') return;

        e.preventDefault();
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
          _csrf: currentCsrfToken,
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
        setStatus(modalStatus, err.message || 'Invalid verification code.', true);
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
        setStatus(statusEl, err.message || 'Failed to generate recovery codes.', true);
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
    initPasskeyRegister(portalCtx);
    initPasskeyAuth();
    initRecoveryCodeActions();
    initPortalActions(portalCtx);
    initTotpModal(portalCtx);
    initRegenerateCodes(portalCtx);
  });
})();
