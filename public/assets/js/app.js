'use strict';

/**
 * Heartbeat Monitoring – Basis-Frontend-Skript (ADR-12 / T6.1)
 *
 * Sicherheitsvorgaben (OWASP ASVS 5.0.0 Level 2):
 * - V3.2.2: Ausschließlich sicheres Text-Rendering (`textContent` / DOM-APIs, keine HTML-Sinks).
 * - V3.4.3: 100 % CSP-konform (keine dynamische Code-Ausführung, keine Inline-Styles/-Handler).
 * - V15.3.6: Prototype-Pollution-sichere Strukturen (`Set`, `Map`, `WeakMap`, `Object.freeze`).
 */
(function initHeartbeatApp() {
  const THEME_STORAGE_KEY = 'hb_theme';
  const ALLOWED_THEMES = new Set(['light', 'dark']);
  const copyResetTimers = new WeakMap();

  const UMLAUT_MAP = new Map([
    ['ä', 'ae'],
    ['ö', 'oe'],
    ['ü', 'ue'],
    ['ß', 'ss'],
    ['Ä', 'ae'],
    ['Ö', 'oe'],
    ['Ü', 'ue'],
  ]);

  /**
   * Liest die gespeicherte Theme-Präferenz sicher aus `localStorage`.
   * @returns {string|null}
   */
  function readStoredTheme() {
    try {
      const value = window.localStorage.getItem(THEME_STORAGE_KEY);
      return value !== null && ALLOWED_THEMES.has(value) ? value : null;
    } catch (_err) {
      return null;
    }
  }

  /**
   * Speichert die Theme-Präferenz sicher in `localStorage`.
   * @param {string} theme
   */
  function writeStoredTheme(theme) {
    if (!ALLOWED_THEMES.has(theme)) {
      return;
    }
    try {
      window.localStorage.setItem(THEME_STORAGE_KEY, theme);
    } catch (_err) {
      // Speicherzugriff im privaten Browsermodus ignorieren
    }
  }

  /**
   * Ermittelt den aktuell effektiven Modus (`light` oder `dark`).
   * @returns {string}
   */
  function getEffectiveTheme() {
    const explicit = document.documentElement.getAttribute('data-theme');
    if (explicit !== null && ALLOWED_THEMES.has(explicit)) {
      return explicit;
    }
    if (typeof window.matchMedia === 'function' && window.matchMedia('(prefers-color-scheme: dark)').matches) {
      return 'dark';
    }
    return 'light';
  }

  /**
   * Wendet ein Theme an und aktualisiert `aria-pressed` aller Toggle-Buttons.
   * @param {string|null} theme
   */
  function applyTheme(theme) {
    if (theme !== null && ALLOWED_THEMES.has(theme)) {
      document.documentElement.setAttribute('data-theme', theme);
    } else {
      document.documentElement.removeAttribute('data-theme');
    }

    const isDark = getEffectiveTheme() === 'dark';
    const toggles = document.querySelectorAll('[data-theme-toggle]');
    toggles.forEach(function updateToggle(button) {
      button.setAttribute('aria-pressed', isDark ? 'true' : 'false');
    });
  }

  /**
   * Erzeugt einen URL-sicheren Slug mit deutscher Umlaut-Normalisierung (für T6.4).
   * @param {string} input
   * @returns {string}
   */
  function slugify(input) {
    if (typeof input !== 'string') {
      return '';
    }

    let replaced = '';
    for (const ch of input) {
      replaced += UMLAUT_MAP.has(ch) ? String(UMLAUT_MAP.get(ch)) : ch;
    }

    const normalized = replaced
      .normalize('NFKD')
      .replace(/[\u0300-\u036f]/g, '')
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, '-')
      .replace(/^-+|-+$/g, '')
      .replace(/-{2,}/g, '-');

    return normalized.slice(0, 80);
  }

  /**
   * Kopiert Text sicher in die Zwischenablage und zeigt temporäres Text-Feedback.
   * @param {HTMLElement} button
   */
  function handleCopyAction(button) {
    let textToCopy = '';
    const directText = button.getAttribute('data-copy-text');
    if (directText !== null && directText !== '') {
      textToCopy = directText;
    } else {
      const targetId = button.getAttribute('data-copy-target');
      if (targetId !== null && targetId !== '') {
        const targetEl = document.getElementById(targetId);
        if (targetEl !== null) {
          textToCopy = targetEl instanceof HTMLInputElement || targetEl instanceof HTMLTextAreaElement
            ? targetEl.value
            : (targetEl.textContent || '').trim();
        }
      }
    }

    if (textToCopy === '') {
      return;
    }

    const showCopiedState = function showCopiedState() {
      const labelEl = button.querySelector('[data-copy-label]') || button;
      const original = button.getAttribute('data-copy-original') || (labelEl.textContent || '').trim();
      const copiedLabel = button.getAttribute('data-copied-label') || 'Kopiert!';

      if (!button.hasAttribute('data-copy-original')) {
        button.setAttribute('data-copy-original', original);
      }

      labelEl.textContent = copiedLabel;

      const existingTimer = copyResetTimers.get(button);
      if (typeof existingTimer === 'number') {
        window.clearTimeout(existingTimer);
      }

      const timerId = window.setTimeout(function resetLabel() {
        labelEl.textContent = original;
        copyResetTimers.delete(button);
      }, 2000);
      copyResetTimers.set(button, timerId);
    };

    if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      navigator.clipboard.writeText(textToCopy).then(showCopiedState).catch(function onClipboardError() {
        fallbackCopy(textToCopy, showCopiedState);
      });
      return;
    }

    fallbackCopy(textToCopy, showCopiedState);
  }

  /**
   * Fallback-Kopierpfad ohne unsichere DOM-Manipulation.
   * @param {string} value
   * @param {function(): void} onSuccess
   */
  function fallbackCopy(value, onSuccess) {
    const textarea = document.createElement('textarea');
    textarea.value = value;
    textarea.setAttribute('readonly', 'readonly');
    textarea.className = 'sr-only';
    document.body.appendChild(textarea);
    textarea.select();
    try {
      if (document.execCommand('copy')) {
        onSuccess();
      }
    } catch (_err) {
      // Ignorieren, falls Browser Kopieren blockiert
    } finally {
      textarea.remove();
    }
  }

  /**
   * Initialisiert den mobilen Navigations-Drawer.
   */
  function initMobileNavigation() {
    const toggle = document.querySelector('[data-nav-toggle]');
    const drawer = document.querySelector('[data-nav-drawer]');
    if (!(toggle instanceof HTMLElement) || !(drawer instanceof HTMLElement)) {
      return;
    }

    const setOpen = function setOpen(open) {
      drawer.classList.toggle('is-open', open);
      toggle.setAttribute('aria-expanded', open ? 'true' : 'false');
    };

    toggle.addEventListener('click', function onNavToggle() {
      const isCurrentlyOpen = drawer.classList.contains('is-open');
      setOpen(!isCurrentlyOpen);
    });

    document.addEventListener('keydown', function onEscape(event) {
      if (event.key === 'Escape' && drawer.classList.contains('is-open')) {
        setOpen(false);
        toggle.focus();
      }
    });
  }

  /**
   * Initialisiert barrierefreie Desktop-Navigations-Dropdowns (E-012).
   */
  function initNavDropdowns() {
    const dropdowns = Array.from(document.querySelectorAll('[data-nav-dropdown]')).filter(
      function isElement(node) {
        return node instanceof HTMLElement;
      },
    );
    if (dropdowns.length === 0) {
      return;
    }

    const setDropdownOpen = function setDropdownOpen(dropdown, open) {
      dropdown.classList.toggle('is-open', open);
      const trigger = dropdown.querySelector('[data-nav-dropdown-toggle]');
      if (trigger instanceof HTMLElement) {
        trigger.setAttribute('aria-expanded', open ? 'true' : 'false');
      }
    };

    const closeAllExcept = function closeAllExcept(exceptDropdown) {
      dropdowns.forEach(function closeItem(item) {
        if (item !== exceptDropdown) {
          setDropdownOpen(item, false);
        }
      });
    };

    dropdowns.forEach(function bindDropdown(dropdown) {
      const trigger = dropdown.querySelector('[data-nav-dropdown-toggle]');
      if (!(trigger instanceof HTMLElement)) {
        return;
      }

      trigger.addEventListener('click', function onDropdownToggle(event) {
        event.stopPropagation();
        const nextOpen = !dropdown.classList.contains('is-open');
        closeAllExcept(dropdown);
        setDropdownOpen(dropdown, nextOpen);
      });

      dropdown.addEventListener('focusout', function onDropdownFocusOut(event) {
        const nextFocus = event.relatedTarget;
        if (nextFocus instanceof Node && dropdown.contains(nextFocus)) {
          return;
        }
        setDropdownOpen(dropdown, false);
      });
    });

    document.addEventListener('click', function onOutsideDropdownClick(event) {
      if (!(event.target instanceof Node)) {
        return;
      }
      dropdowns.forEach(function closeIfOutside(dropdown) {
        if (!dropdown.contains(event.target)) {
          setDropdownOpen(dropdown, false);
        }
      });
    });

    document.addEventListener('keydown', function onDropdownEscape(event) {
      if (event.key !== 'Escape') {
        return;
      }
      dropdowns.forEach(function closeOnEsc(dropdown) {
        if (dropdown.classList.contains('is-open')) {
          setDropdownOpen(dropdown, false);
          const trigger = dropdown.querySelector('[data-nav-dropdown-toggle]');
          if (trigger instanceof HTMLElement) {
            trigger.focus();
          }
        }
      });
    });
  }

  /**
   * Initialisiert globale Event-Delegation (Theme-Toggle, Copy-Buttons, Dismiss-Buttons, Confirm-Formulare).
   */
  function initDelegatedInteractions() {
    document.addEventListener('click', function onDocumentClick(event) {
      if (!(event.target instanceof Element)) {
        return;
      }

      const themeBtn = event.target.closest('[data-theme-toggle]');
      if (themeBtn instanceof HTMLElement) {
        const nextTheme = getEffectiveTheme() === 'dark' ? 'light' : 'dark';
        writeStoredTheme(nextTheme);
        applyTheme(nextTheme);
        return;
      }

      const copyBtn = event.target.closest('[data-copy-target], [data-copy-text]');
      if (copyBtn instanceof HTMLElement) {
        event.preventDefault();
        handleCopyAction(copyBtn);
        return;
      }

      const dismissBtn = event.target.closest('[data-dismiss]');
      if (dismissBtn instanceof HTMLElement) {
        const container = dismissBtn.closest('[data-dismissible]');
        if (container instanceof HTMLElement) {
          container.remove();
        }
      }
    });

    document.addEventListener('submit', function onFormSubmit(event) {
      if (!(event.target instanceof HTMLFormElement)) {
        return;
      }

      const confirmMessage = event.target.getAttribute('data-confirm');
      if (confirmMessage !== null && confirmMessage.trim() !== '') {
        if (!window.confirm(confirmMessage)) {
          event.preventDefault();
        }
      }
    });
  }

  /**
   * Initialisiert Auto-Slug-Verknüpfung (`data-slug-source` -> `data-slug-target`).
   */
  function initAutoSlugFields() {
    const sources = document.querySelectorAll('[data-slug-source]');
    sources.forEach(function bindSlugField(sourceEl) {
      if (!(sourceEl instanceof HTMLInputElement)) {
        return;
      }

      const targetId = sourceEl.getAttribute('data-slug-source');
      if (targetId === null || targetId === '') {
        return;
      }

      const targetEl = document.getElementById(targetId);
      if (!(targetEl instanceof HTMLInputElement)) {
        return;
      }

      let manuallyEdited = targetEl.value.trim() !== '';

      targetEl.addEventListener('input', function onTargetInput() {
        manuallyEdited = targetEl.value.trim() !== '';
      });

      sourceEl.addEventListener('input', function onSourceInput() {
        if (!manuallyEdited) {
          targetEl.value = slugify(sourceEl.value);
        }
      });
    });
  }

  /**
   * Schaltet Provider-spezifische Felder, Hilfetexte und das Wochentagsfeld im Cloud-Backup-Formular um (E-017 / B-013).
   */
  function initCloudBackupForms() {
    const toggleVisibility = function toggleVisibility(el, visible) {
      el.classList.toggle('is-hidden', !visible);
      if (visible) {
        el.removeAttribute('hidden');
      } else {
        el.setAttribute('hidden', '');
      }
    };

    const providerSelect = document.querySelector('[data-cloud-provider-select]');
    if (providerSelect instanceof HTMLSelectElement) {
      const updateProviderFields = function updateProviderFields() {
        const selected = providerSelect.value;
        document.querySelectorAll('[data-cloud-provider-fields]').forEach(function toggleGroup(el) {
          const isMatch = el.getAttribute('data-cloud-provider-fields') === selected;
          toggleVisibility(el, isMatch);
          el.querySelectorAll('input, select, textarea').forEach(function toggleInput(input) {
            if (input instanceof HTMLInputElement || input instanceof HTMLSelectElement || input instanceof HTMLTextAreaElement) {
              input.disabled = !isMatch;
            }
          });
        });
        document.querySelectorAll('[data-cloud-provider-help]').forEach(function toggleHelp(el) {
          const isMatch = el.getAttribute('data-cloud-provider-help') === selected;
          toggleVisibility(el, isMatch);
        });
      };
      providerSelect.addEventListener('change', updateProviderFields);
      updateProviderFields();
    }

    const scheduleSelect = document.querySelector('[data-cloud-schedule-select]');
    const weekdayWrap = document.querySelector('[data-cloud-weekday-wrap]');
    if (scheduleSelect instanceof HTMLSelectElement && weekdayWrap instanceof HTMLElement) {
      const updateScheduleFields = function updateScheduleFields() {
        toggleVisibility(weekdayWrap, scheduleSelect.value === 'weekly');
      };
      scheduleSelect.addEventListener('change', updateScheduleFields);
      updateScheduleFields();
    }

    const editToggles = document.querySelectorAll('[data-cloud-target-edit-toggle]');
    const editRows = document.querySelectorAll('[data-cloud-target-edit-row]');
    if (editToggles.length > 0 && editRows.length > 0) {
      const setEditRowOpen = function setEditRowOpen(targetId, open) {
        let activeRow = null;
        editRows.forEach(function syncRow(row) {
          const rowId = row.getAttribute('data-cloud-target-edit-row');
          const shouldShow = open && rowId === targetId;
          toggleVisibility(row, shouldShow);
          if (shouldShow && row instanceof HTMLElement) {
            activeRow = row;
          }
        });
        editToggles.forEach(function syncToggle(btn) {
          const btnId = btn.getAttribute('data-cloud-target-edit-toggle');
          btn.setAttribute('aria-expanded', open && btnId === targetId ? 'true' : 'false');
        });
        if (activeRow instanceof HTMLElement) {
          const firstInput = activeRow.querySelector('input[type="text"], input[type="url"], input[type="number"]');
          if (firstInput instanceof HTMLInputElement) {
            firstInput.focus();
          }
        }
      };

      editToggles.forEach(function bindToggle(btn) {
        btn.addEventListener('click', function onToggleEdit() {
          const targetId = btn.getAttribute('data-cloud-target-edit-toggle');
          if (!targetId) {
            return;
          }
          const isCurrentlyOpen = btn.getAttribute('aria-expanded') === 'true';
          setEditRowOpen(targetId, !isCurrentlyOpen);
        });
      });

      document.querySelectorAll('[data-cloud-target-edit-close]').forEach(function bindClose(btn) {
        btn.addEventListener('click', function onCloseEdit() {
          const targetId = btn.getAttribute('data-cloud-target-edit-close');
          if (targetId) {
            setEditRowOpen(targetId, false);
          }
        });
      });
    }

    // OAuth2-Start per fetch + Top-Level-Navigation (B-014): umgeht CSP `form-action 'self'` ohne CSP-Lockerung
    const oauthClientErrorBox = document.querySelector('[data-cloud-oauth-client-error]');
    const oauthClientErrorText = document.querySelector('[data-cloud-oauth-client-error-text]');
    const showOAuthClientError = function showOAuthClientError(message) {
      if (oauthClientErrorBox instanceof HTMLElement && oauthClientErrorText instanceof HTMLElement) {
        oauthClientErrorText.textContent = message;
        toggleVisibility(oauthClientErrorBox, true);
        oauthClientErrorBox.scrollIntoView({ behavior: 'smooth', block: 'center' });
      }
    };
    const allowedOAuthHosts = ['accounts.google.com', 'www.dropbox.com'];

    document.querySelectorAll('[data-cloud-oauth-start-form]').forEach(function bindOAuthStart(form) {
      if (!(form instanceof HTMLFormElement)) {
        return;
      }
      form.addEventListener('submit', function onOAuthSubmit(event) {
        event.preventDefault();
        if (oauthClientErrorBox instanceof HTMLElement) {
          toggleVisibility(oauthClientErrorBox, false);
        }

        const submitBtn = form.querySelector('button[type="submit"]');
        if (submitBtn instanceof HTMLButtonElement) {
          submitBtn.disabled = true;
        }

        fetch(form.action, {
          method: 'POST',
          headers: { Accept: 'application/json' },
          body: new FormData(form),
          credentials: 'same-origin',
        })
          .then(function onResponse(res) {
            return res.json().catch(function onInvalidJson() {
              return { ok: false, error: 'Unerwartete Server-Antwort (HTTP ' + String(res.status) + ').' };
            }).then(function wrapPayload(payload) {
              return { status: res.status, ok: res.ok, payload: payload };
            });
          })
          .then(function onParsed(result) {
            const payload = result.payload && typeof result.payload === 'object' ? result.payload : {};
            const authUrl = typeof payload.authorize_url === 'string' ? payload.authorize_url : '';
            if (result.ok && payload.ok === true && authUrl !== '') {
              let parsedUrl = null;
              try {
                parsedUrl = new URL(authUrl);
              } catch (e) {
                parsedUrl = null;
              }
              if (parsedUrl !== null && parsedUrl.protocol === 'https:' && allowedOAuthHosts.indexOf(parsedUrl.hostname) !== -1) {
                window.location.assign(parsedUrl.toString());
                return;
              }
              showOAuthClientError('Ungültige OAuth2-Weiterleitungs-URL vom Server erhalten.');
            } else {
              const errMsg = typeof payload.error === 'string' && payload.error.trim() !== ''
                ? payload.error.trim()
                : 'OAuth2-Verbindung konnte nicht gestartet werden (HTTP ' + String(result.status) + ').';
              showOAuthClientError(errMsg);
            }
            if (submitBtn instanceof HTMLButtonElement) {
              submitBtn.disabled = false;
            }
          })
          .catch(function onNetworkError() {
            showOAuthClientError('Netzwerkfehler beim Starten der OAuth2-Verbindung. Bitte erneut versuchen.');
            if (submitBtn instanceof HTMLButtonElement) {
              submitBtn.disabled = false;
            }
          });
      });
    });

    const autoScrollAlert = document.querySelector('[data-auto-scroll-alert]');
    if (autoScrollAlert instanceof HTMLElement) {
      autoScrollAlert.scrollIntoView({ behavior: 'smooth', block: 'center' });
    }
  }

  // Gespeichertes Theme sofort anwenden
  applyTheme(readStoredTheme());

  /**
   * Klappt die Inline-Bearbeitungszeilen für Metrik-Schwellwertregeln in `/devices/{id}` auf/zu (E-021).
   */
  function initMetricRuleEditForms() {
    const editToggles = document.querySelectorAll('[data-metric-rule-edit-toggle]');
    const editRows = document.querySelectorAll('[data-metric-rule-edit-row]');
    if (editToggles.length === 0 || editRows.length === 0) {
      return;
    }

    const setEditRowOpen = function setEditRowOpen(ruleId, open) {
      let activeRow = null;
      editRows.forEach(function syncRow(row) {
        const rowId = row.getAttribute('data-metric-rule-edit-row');
        const shouldShow = open && rowId === ruleId;
        row.classList.toggle('is-hidden', !shouldShow);
        if (shouldShow) {
          row.removeAttribute('hidden');
          if (row instanceof HTMLElement) {
            activeRow = row;
          }
        } else {
          row.setAttribute('hidden', '');
        }
      });
      editToggles.forEach(function syncToggle(btn) {
        const btnId = btn.getAttribute('data-metric-rule-edit-toggle');
        btn.setAttribute('aria-expanded', open && btnId === ruleId ? 'true' : 'false');
      });
      if (activeRow instanceof HTMLElement) {
        const firstInput = activeRow.querySelector('input[type="text"], select');
        if (firstInput instanceof HTMLElement) {
          firstInput.focus();
        }
      }
    };

    editToggles.forEach(function bindToggle(btn) {
      btn.addEventListener('click', function onToggleEdit() {
        const ruleId = btn.getAttribute('data-metric-rule-edit-toggle');
        if (!ruleId) {
          return;
        }
        const isCurrentlyOpen = btn.getAttribute('aria-expanded') === 'true';
        setEditRowOpen(ruleId, !isCurrentlyOpen);
      });
    });

    document.querySelectorAll('[data-metric-rule-edit-close]').forEach(function bindClose(btn) {
      btn.addEventListener('click', function onCloseEdit() {
        const ruleId = btn.getAttribute('data-metric-rule-edit-close');
        if (ruleId) {
          setEditRowOpen(ruleId, false);
        }
      });
    });
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', function onReady() {
      applyTheme(readStoredTheme());
      initMobileNavigation();
      initNavDropdowns();
      initDelegatedInteractions();
      initAutoSlugFields();
      initCloudBackupForms();
      initMetricRuleEditForms();
    });
  } else {
    initMobileNavigation();
    initNavDropdowns();
    initDelegatedInteractions();
    initAutoSlugFields();
    initCloudBackupForms();
    initMetricRuleEditForms();
  }

  // Eingefrorene Hilfsfunktionen für spätere Module (T6.3 / T6.4)
  Object.defineProperty(window, 'HeartbeatUI', {
    value: Object.freeze({
      slugify: slugify,
      getEffectiveTheme: getEffectiveTheme,
    }),
    writable: false,
    configurable: false,
    enumerable: false,
  });
})();
