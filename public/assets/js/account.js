'use strict';

/**
 * Heartbeat Monitoring – Interaktive Konto-, Alarmkanal- & Passkey-Helfer (T6.5)
 *
 * Sicherheitsvorgaben (OWASP ASVS 5.0.0 Level 2):
 * - V3.2.2: Ausschließlich sicheres Text-Rendering (`textContent` / DOM-APIs).
 * - V3.4.3: 100 % CSP-konform (CSS-Klassen statt Inline-Styles, 0 externe URLs).
 * - V15.3.6: Prototype-Pollution-sichere Datenstrukturen (`Set`).
 */
(function initAccountUi() {
  const ALLOWED_TYPES = new Set([
    'email',
    'pushover',
    'ntfy',
    'telegram',
    'gotify',
    'discord',
    'slack',
    'webhook',
  ]);

  const ALLOWED_SCOPES = new Set(['all', 'locations', 'devices']);

  function base64UrlToUint8Array(base64Url) {
    const padded = String(base64Url)
      .replace(/-/g, '+')
      .replace(/_/g, '/')
      .padEnd(Math.ceil(String(base64Url).length / 4) * 4, '=');
    const binary = window.atob(padded);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  }

  function bufferToBase64Url(buffer) {
    const bytes = new Uint8Array(buffer);
    let binary = '';
    for (let i = 0; i < bytes.byteLength; i += 1) {
      binary += String.fromCharCode(bytes[i]);
    }
    return window.btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
  }

  /**
   * Steuert Sichtbarkeit & Aktivierung der Adapter-Felder beim Anlegen eines Alarmierungskanals.
   */
  function initChannelTypeSwitcher() {
    const form = document.querySelector('[data-channel-create-form]');
    if (!(form instanceof HTMLFormElement)) {
      return;
    }

    const select = form.querySelector('[data-channel-type-select]');
    const panels = form.querySelectorAll('[data-channel-type-panel]');
    if (!(select instanceof HTMLSelectElement) || panels.length === 0) {
      return;
    }

    const syncPanels = function syncPanels() {
      const selected = ALLOWED_TYPES.has(select.value) ? select.value : 'email';
      panels.forEach(function togglePanel(panel) {
        if (!(panel instanceof HTMLElement)) {
          return;
        }
        const panelType = panel.getAttribute('data-channel-type-panel');
        const active = panelType === selected;
        panel.classList.toggle('is-hidden', !active);
        const inputs = panel.querySelectorAll('input, select, textarea');
        inputs.forEach(function setDisabled(field) {
          if (field instanceof HTMLInputElement || field instanceof HTMLSelectElement || field instanceof HTMLTextAreaElement) {
            field.disabled = !active;
          }
        });
      });
    };

    select.addEventListener('change', syncPanels);
    syncPanels();
  }

  /**
   * Steuert die Sichtbarkeit der Standort-/Geräte-Auswahl je Scope-Modus.
   */
  function initScopeSwitchers() {
    const forms = document.querySelectorAll('[data-channel-scope-form]');
    forms.forEach(function bindScopeForm(form) {
      if (!(form instanceof HTMLFormElement)) {
        return;
      }
      const select = form.querySelector('[data-scope-mode-select]');
      const panels = form.querySelectorAll('[data-scope-panel]');
      if (!(select instanceof HTMLSelectElement) || panels.length === 0) {
        return;
      }

      const syncScope = function syncScope() {
        const mode = ALLOWED_SCOPES.has(select.value) ? select.value : 'all';
        panels.forEach(function toggleScopePanel(panel) {
          if (!(panel instanceof HTMLElement)) {
            return;
          }
          const targetMode = panel.getAttribute('data-scope-panel');
          panel.classList.toggle('is-hidden', targetMode !== mode);
        });
      };

      select.addEventListener('change', syncScope);
      syncScope();
    });
  }

  /**
   * Registriert einen neuen WebAuthn-/FIDO2-Passkey im Browser über die JSON-Endpunkte.
   */
  function initPasskeyRegistration() {
    const form = document.querySelector('[data-passkey-register-form]');
    if (!(form instanceof HTMLFormElement)) {
      return;
    }

    const labelInput = form.querySelector('[data-passkey-label-input]');
    const statusEl = form.querySelector('[data-passkey-status]');
    const submitBtn = form.querySelector('[data-passkey-register-btn]');
    const csrfInput = form.querySelector('input[name="_csrf"]');
    const optionsUrl = form.getAttribute('data-options-endpoint') || '';
    const verifyUrl = form.getAttribute('data-verify-endpoint') || '';

    if (
      !(labelInput instanceof HTMLInputElement)
      || !(statusEl instanceof HTMLElement)
      || !(submitBtn instanceof HTMLButtonElement)
      || !(csrfInput instanceof HTMLInputElement)
      || optionsUrl === ''
      || verifyUrl === ''
    ) {
      return;
    }

    form.addEventListener('submit', function onRegisterSubmit(event) {
      event.preventDefault();

      if (!window.PublicKeyCredential || !navigator.credentials || typeof navigator.credentials.create !== 'function') {
        statusEl.textContent = 'Dieser Browser unterstützt keine WebAuthn-Passkeys.';
        return;
      }

      const label = labelInput.value.trim();
      if (label.length < 2) {
        statusEl.textContent = 'Bitte eine Bezeichnung (mindestens 2 Zeichen) für den Passkey angeben.';
        return;
      }

      submitBtn.disabled = true;
      statusEl.textContent = 'Passkey-Anfrage wird vorbereitet …';

      window.fetch(optionsUrl, {
        method: 'POST',
        credentials: 'same-origin',
        headers: {
          'Accept': 'application/json',
          'X-CSRF-Token': csrfInput.value,
        },
      })
        .then(function parseOptions(res) {
          if (!res.ok) {
            throw new Error('Passkey-Optionen konnten nicht geladen werden.');
          }
          return res.json();
        })
        .then(function startCeremony(options) {
          const publicKey = Object.assign({}, options);
          publicKey.challenge = base64UrlToUint8Array(options.challenge);
          if (options.user && typeof options.user.id === 'string') {
            publicKey.user = Object.assign({}, options.user, {
              id: base64UrlToUint8Array(options.user.id),
            });
          }
          if (Array.isArray(options.excludeCredentials)) {
            publicKey.excludeCredentials = options.excludeCredentials.map(function mapCred(item) {
              return Object.assign({}, item, {
                id: base64UrlToUint8Array(item.id),
              });
            });
          }

          statusEl.textContent = 'Bitte Passkey am Gerät oder Sicherheitsschlüssel bestätigen …';
          return navigator.credentials.create({ publicKey: publicKey });
        })
        .then(function sendVerification(credential) {
          if (!credential || !credential.response) {
            throw new Error('Passkey-Erstellung abgebrochen.');
          }

          const payload = {
            label: label,
            credential: {
              id: credential.id,
              rawId: bufferToBase64Url(credential.rawId),
              type: credential.type,
              response: {
                clientDataJSON: bufferToBase64Url(credential.response.clientDataJSON),
                attestationObject: bufferToBase64Url(credential.response.attestationObject),
              },
            },
          };

          return window.fetch(verifyUrl, {
            method: 'POST',
            credentials: 'same-origin',
            headers: {
              'Content-Type': 'application/json',
              'Accept': 'application/json',
              'X-CSRF-Token': csrfInput.value,
            },
            body: JSON.stringify(payload),
          });
        })
        .then(function handleVerifyResponse(res) {
          return res.json().then(function wrap(data) {
            return { ok: res.ok, data: data };
          });
        })
        .then(function onDone(result) {
          if (!result.ok) {
            const msg = result.data && typeof result.data.error === 'string'
              ? result.data.error
              : 'Passkey-Registrierung fehlgeschlagen.';
            statusEl.textContent = msg;
            submitBtn.disabled = false;
            return;
          }
          statusEl.textContent = 'Passkey erfolgreich registriert. Seite wird aktualisiert …';
          window.location.reload();
        })
        .catch(function onError(err) {
          statusEl.textContent = err instanceof Error && err.message
            ? err.message
            : 'Passkey-Registrierung fehlgeschlagen.';
          submitBtn.disabled = false;
        });
    });
  }

  function init() {
    initChannelTypeSwitcher();
    initScopeSwitchers();
    initPasskeyRegistration();
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
