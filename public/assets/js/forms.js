'use strict';

/**
 * Heartbeat Monitoring – Interaktive Formular-Helfer (T6.4)
 *
 * Sicherheitsvorgaben (OWASP ASVS 5.0.0 Level 2):
 * - V3.2.2: Ausschließlich sicheres Text-Rendering (`textContent` & DOM-Nodes).
 * - V3.4.3: 100 % CSP-konform (keine dynamische Code-Ausführung, keine Inline-Styles/-Handler).
 * - V3.5.1: Alle POST-Abfragen senden das Synchronizer-Token im Header `X-CSRF-Token`.
 * - V15.3.6: Sichere Datenstrukturen (`Set`, `Map`).
 */
(function initDeviceForms() {
  const ALLOWED_SCHEDULE_MODES = new Set(['simple', 'cron']);

  /**
   * Liest das CSRF-Synchronizer-Token aus dem aktuellen Formular.
   * @param {HTMLFormElement} form
   * @returns {string}
   */
  function getCsrfToken(form) {
    const input = form.querySelector('input[name="_csrf"]');
    return input instanceof HTMLInputElement ? input.value.trim() : '';
  }

  /**
   * Lokale Fallback-Slug-Normalisierung über `window.HeartbeatUI.slugify`.
   * @param {string} raw
   * @returns {string}
   */
  function localSlugify(raw) {
    if (window.HeartbeatUI && typeof window.HeartbeatUI.slugify === 'function') {
      return window.HeartbeatUI.slugify(raw);
    }

    return String(raw || '')
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, '-')
      .replace(/^-+|-+$/g, '')
      .slice(0, 80);
  }

  /**
   * Führt eine CSRF-geschützte JSON-POST-Anfrage gegen eigene Same-Origin-Endpunkte aus.
   * @param {string} endpoint
   * @param {string} csrfToken
   * @param {Record<string, unknown>} payload
   * @param {AbortSignal} signal
   * @returns {Promise<{ok: boolean, status: number, data: Record<string, unknown>}>}
   */
  async function postJson(endpoint, csrfToken, payload, signal) {
    const headers = new Headers();
    headers.set('Accept', 'application/json');
    headers.set('Content-Type', 'application/json; charset=UTF-8');
    if (csrfToken !== '') {
      headers.set('X-CSRF-Token', csrfToken);
    }

    const response = await window.fetch(endpoint, {
      method: 'POST',
      credentials: 'same-origin',
      headers: headers,
      body: JSON.stringify(payload),
      signal: signal,
    });

    let data = {};
    try {
      const parsed = await response.json();
      if (parsed !== null && typeof parsed === 'object' && !Array.isArray(parsed)) {
        data = parsed;
      }
    } catch (_err) {
      data = {};
    }

    return {
      ok: response.ok,
      status: response.status,
      data: data,
    };
  }

  /**
   * Initialisiert ein einzelnes Geräte-Formular.
   * @param {HTMLFormElement} form
   */
  function bindDeviceForm(form) {
    const isEdit = form.getAttribute('data-is-edit') === '1';
    const excludeDeviceIdRaw = (form.getAttribute('data-exclude-device-id') || '').trim();
    const excludeDeviceId = /^\d+$/.test(excludeDeviceIdRaw) ? Number.parseInt(excludeDeviceIdRaw, 10) : null;
    const slugEndpoint = form.getAttribute('data-slug-endpoint') || '/devices/suggest-slug';
    const cronPreviewEndpoint = form.getAttribute('data-cron-preview-endpoint') || '/schedule/preview';

    const locationSelect = form.querySelector('[data-device-location]');
    const nameInput = form.querySelector('[data-device-name]');
    const slugInput = form.querySelector('[data-device-slug]');
    const slugRegenerateBtn = form.querySelector('[data-slug-regenerate]');
    const slugFeedback = form.querySelector('[data-slug-feedback]');

    const scheduleRadios = Array.from(form.querySelectorAll('[data-schedule-radio]')).filter(
      function isRadio(el) {
        return el instanceof HTMLInputElement;
      },
    );
    const simplePanel = form.querySelector('[data-schedule-panel="simple"]');
    const cronPanel = form.querySelector('[data-schedule-panel="cron"]');
    const simpleIntervalInput = form.querySelector('[data-simple-input]');
    const cronExprInput = form.querySelector('[data-cron-expression]');
    const cronTzSelect = form.querySelector('[data-cron-timezone]');
    const cronPreviewBody = form.querySelector('[data-cron-preview-body]');

    // -----------------------------------------------------------------------
    // 1. Live-Auto-Slug & Dubletten-Prüfung gegen Server-Endpunkt
    // -----------------------------------------------------------------------
    let slugManuallyEdited = isEdit || (slugInput instanceof HTMLInputElement && slugInput.value.trim() !== '');
    let slugTimer = null;
    let slugAbort = null;

    /**
     * Rendert sicheres Text-Feedback für den Slug-Status.
     * @param {string} state - 'ok' | 'warning' | 'error' | 'hidden'
     * @param {string} message
     * @param {string|null} suggestedSlug
     */
    function renderSlugFeedback(state, message, suggestedSlug) {
      if (!(slugFeedback instanceof HTMLElement)) {
        return;
      }

      slugFeedback.classList.remove('is-hidden', 'slug-feedback--ok', 'slug-feedback--warning', 'slug-feedback--error');

      if (state === 'hidden' || message === '') {
        slugFeedback.classList.add('is-hidden');
        slugFeedback.replaceChildren();
        return;
      }

      slugFeedback.classList.add('slug-feedback--' + state);

      const textSpan = document.createElement('span');
      textSpan.textContent = message;

      const nodes = [textSpan];
      if (suggestedSlug !== null && suggestedSlug !== '' && slugInput instanceof HTMLInputElement) {
        const applyBtn = document.createElement('button');
        applyBtn.type = 'button';
        applyBtn.className = 'btn btn--secondary btn--sm';
        applyBtn.textContent = 'Vorschlag „' + suggestedSlug + '“ übernehmen';
        applyBtn.addEventListener('click', function onApplySuggested() {
          slugInput.value = suggestedSlug;
          slugManuallyEdited = true;
          renderSlugFeedback('ok', 'Vorgeschlagener Slug „' + suggestedSlug + '“ übernommen und verfügbar.', null);
        });
        nodes.push(applyBtn);
      }

      slugFeedback.replaceChildren.apply(slugFeedback, nodes);
    }

    function scheduleSlugServerCheck(sourceText, autoApplySuggested) {
      if (!(locationSelect instanceof HTMLSelectElement) || !(slugInput instanceof HTMLInputElement)) {
        return;
      }

      const trimmed = sourceText.trim();
      const locationId = Number.parseInt(locationSelect.value, 10);
      if (trimmed === '' || Number.isNaN(locationId) || locationId < 1) {
        renderSlugFeedback('hidden', '', null);
        return;
      }

      if (slugTimer !== null) {
        window.clearTimeout(slugTimer);
      }

      slugTimer = window.setTimeout(function runSlugCheck() {
        if (slugAbort !== null) {
          slugAbort.abort();
        }
        slugAbort = new AbortController();

        const payload = {
          location_id: locationId,
          name: trimmed,
        };
        if (excludeDeviceId !== null) {
          payload.exclude_device_id = excludeDeviceId;
        }

        postJson(slugEndpoint, getCsrfToken(form), payload, slugAbort.signal)
          .then(function onSlugResult(result) {
            if (!result.ok) {
              const errors = Array.isArray(result.data.errors) ? result.data.errors : [];
              const firstError = typeof errors[0] === 'string' ? errors[0] : 'Slug konnte nicht geprüft werden.';
              renderSlugFeedback('error', firstError, null);
              return;
            }

            const baseSlug = typeof result.data.base_slug === 'string' ? result.data.base_slug : '';
            const suggestedSlug = typeof result.data.suggested_slug === 'string' ? result.data.suggested_slug : '';
            const isDuplicate = result.data.is_duplicate === true;

            if (autoApplySuggested && !slugManuallyEdited && suggestedSlug !== '') {
              slugInput.value = suggestedSlug;
            }

            if (isDuplicate && suggestedSlug !== '') {
              if (autoApplySuggested && !slugManuallyEdited) {
                renderSlugFeedback(
                  'warning',
                  'Slug „' + baseSlug + '“ ist an diesem Standort bereits vergeben – automatisch auf „' + suggestedSlug + '“ angepasst.',
                  null,
                );
              } else {
                renderSlugFeedback(
                  'warning',
                  'Slug „' + baseSlug + '“ ist an diesem Standort bereits vergeben.',
                  suggestedSlug,
                );
              }
              return;
            }

            if (baseSlug !== '') {
              renderSlugFeedback('ok', 'Slug „' + baseSlug + '“ ist an diesem Standort verfügbar.', null);
            } else {
              renderSlugFeedback('hidden', '', null);
            }
          })
          .catch(function onSlugError(err) {
            if (err && err.name === 'AbortError') {
              return;
            }
            // Bei Netzwerkfehler bleibt das Formular uneingeschränkt serverseitig nutzbar.
          });
      }, 250);
    }

    if (nameInput instanceof HTMLInputElement && slugInput instanceof HTMLInputElement) {
      nameInput.addEventListener('input', function onNameInput() {
        if (!slugManuallyEdited) {
          slugInput.value = localSlugify(nameInput.value);
          scheduleSlugServerCheck(nameInput.value, true);
        }
      });

      slugInput.addEventListener('input', function onSlugInput() {
        const current = slugInput.value.trim();
        slugManuallyEdited = current !== '';
        if (current === '') {
          const fallbackName = nameInput.value.trim();
          if (fallbackName !== '') {
            scheduleSlugServerCheck(fallbackName, true);
          } else {
            renderSlugFeedback('hidden', '', null);
          }
          return;
        }
        scheduleSlugServerCheck(current, false);
      });

      if (locationSelect instanceof HTMLSelectElement) {
        locationSelect.addEventListener('change', function onLocationChange() {
          const probe = slugManuallyEdited && slugInput.value.trim() !== ''
            ? slugInput.value.trim()
            : nameInput.value.trim();
          scheduleSlugServerCheck(probe, !slugManuallyEdited);
        });
      }

      if (slugRegenerateBtn instanceof HTMLButtonElement) {
        slugRegenerateBtn.addEventListener('click', function onRegenerateSlug() {
          slugManuallyEdited = false;
          slugInput.value = localSlugify(nameInput.value);
          scheduleSlugServerCheck(nameInput.value, true);
        });
      }
    }

    // -----------------------------------------------------------------------
    // 2. Zeitplan-Modus (Einfaches Intervall vs. Cron-Expression)
    // -----------------------------------------------------------------------
    function getSelectedScheduleMode() {
      for (const radio of scheduleRadios) {
        if (radio.checked && ALLOWED_SCHEDULE_MODES.has(radio.value)) {
          return radio.value;
        }
      }
      return 'simple';
    }

    function syncSchedulePanels() {
      const mode = getSelectedScheduleMode();
      const isCron = mode === 'cron';

      if (simplePanel instanceof HTMLElement) {
        simplePanel.classList.toggle('is-hidden', isCron);
      }
      if (cronPanel instanceof HTMLElement) {
        cronPanel.classList.toggle('is-hidden', !isCron);
      }

      if (simpleIntervalInput instanceof HTMLInputElement) {
        simpleIntervalInput.required = !isCron;
      }
      if (cronExprInput instanceof HTMLInputElement) {
        cronExprInput.required = isCron;
      }

      if (isCron) {
        scheduleCronPreview(0);
      }
    }

    scheduleRadios.forEach(function bindScheduleRadio(radio) {
      radio.addEventListener('change', syncSchedulePanels);
    });

    // -----------------------------------------------------------------------
    // 3. Live-Cron-Übersetzung (Deutsch) & nächste Ausführungen
    // -----------------------------------------------------------------------
    let cronTimer = null;
    let cronAbort = null;

    function renderCronPreviewMessage(text, isError) {
      if (!(cronPreviewBody instanceof HTMLElement)) {
        return;
      }
      const p = document.createElement('p');
      p.className = isError ? 'form-error' : 'form-help';
      p.textContent = text;
      cronPreviewBody.replaceChildren(p);
    }

    function renderCronPreviewData(descriptionDe, timezone, upcomingRuns) {
      if (!(cronPreviewBody instanceof HTMLElement)) {
        return;
      }

      const nodes = [];

      const desc = document.createElement('p');
      desc.className = 'cron-preview__translation';
      desc.textContent = descriptionDe;
      nodes.push(desc);

      if (upcomingRuns.length > 0) {
        const sub = document.createElement('p');
        sub.className = 'form-help';
        sub.textContent = 'Nächste 5 erwartete Ausführungen (' + timezone + '):';
        nodes.push(sub);

        const list = document.createElement('ul');
        list.className = 'cron-preview__runs';
        upcomingRuns.forEach(function appendRun(item) {
          if (item !== null && typeof item === 'object' && typeof item.local === 'string') {
            const li = document.createElement('li');
            li.className = 'text-mono';
            li.textContent = item.local;
            list.appendChild(li);
          }
        });
        nodes.push(list);
      }

      cronPreviewBody.replaceChildren.apply(cronPreviewBody, nodes);
    }

    function scheduleCronPreview(delayMs) {
      if (!(cronExprInput instanceof HTMLInputElement) || !(cronPreviewBody instanceof HTMLElement)) {
        return;
      }

      const expression = cronExprInput.value.trim();
      const timezone = cronTzSelect instanceof HTMLSelectElement ? cronTzSelect.value : 'Europe/Vienna';

      if (cronTimer !== null) {
        window.clearTimeout(cronTimer);
      }

      if (expression === '') {
        renderCronPreviewMessage('Bitte einen 5-teiligen Cron-Ausdruck eingeben (z. B. 0 3 * * *).', false);
        return;
      }

      cronTimer = window.setTimeout(function runCronPreview() {
        if (cronAbort !== null) {
          cronAbort.abort();
        }
        cronAbort = new AbortController();

        postJson(
          cronPreviewEndpoint,
          getCsrfToken(form),
          {
            expression: expression,
            timezone: timezone,
            count: 5,
          },
          cronAbort.signal,
        )
          .then(function onCronResult(result) {
            if (!result.ok) {
              const errors = Array.isArray(result.data.errors) ? result.data.errors : [];
              const firstError = typeof errors[0] === 'string'
                ? errors[0]
                : 'Ungültiger Cron-Ausdruck. Bitte Syntax prüfen.';
              renderCronPreviewMessage(firstError, true);
              return;
            }

            const descriptionDe = typeof result.data.description_de === 'string' ? result.data.description_de : '';
            const tz = typeof result.data.timezone === 'string' ? result.data.timezone : timezone;
            const upcomingRuns = Array.isArray(result.data.upcoming_runs) ? result.data.upcoming_runs : [];
            renderCronPreviewData(descriptionDe, tz, upcomingRuns);
          })
          .catch(function onCronError(err) {
            if (err && err.name === 'AbortError') {
              return;
            }
            renderCronPreviewMessage('Live-Vorschau aktuell nicht erreichbar. Der Ausdruck wird beim Speichern geprüft.', false);
          });
      }, delayMs);
    }

    if (cronExprInput instanceof HTMLInputElement) {
      cronExprInput.addEventListener('input', function onCronExprInput() {
        scheduleCronPreview(300);
      });
    }

    if (cronTzSelect instanceof HTMLSelectElement) {
      cronTzSelect.addEventListener('change', function onCronTzChange() {
        scheduleCronPreview(100);
      });
    }

    // -----------------------------------------------------------------------
    // 4. Klickbare Vorlagen aus dem integrierten Cron-Cheatsheet
    // -----------------------------------------------------------------------
    const presetButtons = form.querySelectorAll('[data-cron-preset]');
    presetButtons.forEach(function bindPreset(button) {
      if (!(button instanceof HTMLButtonElement)) {
        return;
      }
      button.addEventListener('click', function onPresetClick() {
        const expr = (button.getAttribute('data-cron-preset') || '').trim();
        if (expr === '' || !(cronExprInput instanceof HTMLInputElement)) {
          return;
        }

        const cronRadio = scheduleRadios.find(function findCron(radio) {
          return radio.value === 'cron';
        });
        if (cronRadio) {
          cronRadio.checked = true;
        }

        cronExprInput.value = expr;
        syncSchedulePanels();
        cronExprInput.focus();
      });
    });

    // Initiale Sichtbarkeit der Zeitplan-Panels angleichen
    syncSchedulePanels();
  }

  function initAll() {
    const forms = document.querySelectorAll('form[data-device-form]');
    forms.forEach(function initEach(formEl) {
      if (formEl instanceof HTMLFormElement) {
        bindDeviceForm(formEl);
      }
    });
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', initAll);
  } else {
    initAll();
  }
})();
