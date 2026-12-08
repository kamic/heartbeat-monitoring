# Heartbeat Monitoring – Zentrales Status-Dashboard

Schlankes, nach **OWASP ASVS 5.0.0 (Level 2)** gehärtetes Status-Dashboard und Dead-Man's-Switch-Monitoring für Heimnetz- und Serversysteme (Home Assistant, NAS, Backup-Jobs, Server) – speziell optimiert für **Shared-Webhosting** (z. B. World4You) ohne Docker, ohne `ext-imap` und ohne dauerhafte Hintergrundprozesse.

> **Status:** In aktiver Entwicklung – **Phasen 0 bis 5** sind vollständig umgesetzt und deterministisch verifiziert (`PHPStan Level 8 + Strict Rules: 245/245, 0 Fehler`, `PHPUnit: 302 Tests / 2367 Assertions`).

---

## Umsetzungsstand

| Phase | Umfang | Status |
|---|---|---|
| **Phase 0** | PHP-8.5-Toolchain (WSL2), Composer-Setup, PHPStan Level 8 + Strict Rules, PHPUnit | ✅ Erledigt |
| **Phase 1** | Kryptografie (`libsodium` AEAD, Argon2id, CSPRNG), Apache-/Header-/Host-Isolation, Doctrine-ORM-3-Schema (16 Tabellen + Migration), `SettingsService`, `AuditLogger`, `RateLimiterService`, `ErrorHandlerMiddleware`, SSRF-geschützter `SafeHttpClient` | ✅ Erledigt |
| **Phase 2** | DB-Sessions (`__Host-`-Cookie) & Anti-CSRF, `AuthorizationService` (Admin/Viewer, IDOR/BOPLA), Erst-Setup-Assistent (`/setup`), Login + TOTP (lokaler SVG-QR, Replay-Schutz) + Recovery-Codes, Passkeys/WebAuthn (FIDO2 mit UV), Konto- & Admin-Benutzerverwaltung | ✅ Erledigt |
| **Phase 3** | Standorte (128-Bit `ping_key` + Rotation, Pause), Zeitpläne & deutscher Cron-Expression-Übersetzer inkl. Cheatsheet/DST-Sicherheit, Geräte (Auto-Slug mit Dubletten-Auflösung, UUIDv4 + `ping_token`), `PingFilterService` (`healthchecks.io`-Logik) & `MetricRuleService` (8 Operatoren, max. 30 Regeln/Gerät) | ✅ Erledigt |
| **Phase 4** | Zentrale `HeartbeatIngestionService`-Pipeline (10-KB-Body-Limit, 30/Min-Rate-Limit, atomare Status-/Recovery-Events) & **alle 5 Heartbeat-Eingangsadapter** (Healthchecks.io, Uptime Kuma Push, Custom-JSON-Metrik-API, Generischer Webhook, Pure-PHP-TLS-IMAP) | ✅ Erledigt |
| **Phase 5** | Alarmierungs-Engine (`NotificationDispatcher`, Quiet Hours inkl. Mitternacht-Übergang, Wiederholungen, automatischer E-Mail-Fallback), **alle 8 Benachrichtigungs-Adapter** (E-Mail SMTP/TLS, Pushover, ntfy, Telegram, Gotify, Discord, Slack, Webhook), Hintergrund-Services (`CheckEvaluatorService`, `DailyDigestService`, `WatchdogService`, `RetentionService`), externer Cron-Endpunkt `POST /cron/run` (Bearer-Auth, DB-Mutex `cron_locks`, < 15 s Budget, < 1 KB JSON) sowie Admin-exklusive In-App-Update- & CVE-Prüfung (`ComponentUpdateCheckService`, 17. Tabelle `component_updates`) | ✅ Erledigt |
| **Phase 6** | Modernes responsives Twig-/CSS-/Vanilla-JS-UI, SVG-Metrik-Charts, Hilfeseiten (`/help`), Pure-PHP verschlüsseltes Backup & Host-Umzugs-Restore | ⬜ Offen |
| **Phase 7** | Dedizierte OWASP-ASVS-5.0.0-L2-Testsuite, SBOM/`composer audit`, World4You-Release-Skript (`scripts/build-release.ps1`) & Go-Live-Checkliste | ⬜ Offen |

---

## Funktionsumfang

- **Standorte & Geräte:** Beliebig viele Standorte (datenminimiert: nur Name) mit beliebig vielen Geräten (Name, Aufstellort, Auto-Slug, Beschreibung, einfache Intervalle & Cron-Expressions inkl. deutscher Übersetzung/Cheatsheet, Grace Time, Pause-Modus, Filter- & Metrik-Schwellwertregeln).
- **Modulare Heartbeat-Endpunkte** *(einzeln in `app_settings` aktivierbar; deaktivierte Endpunkte liefern strikt `404`)*:
  - **Healthchecks.io:** `GET`/`POST`/`HEAD` `/ping/{uuid}` & `/ping/{ping_key}/{slug}` inkl. `/start`, `/fail`, `/log`, `/{0..255}`, `?rid=`-Laufzeitberechnung und optionalem `Authorization: Bearer`-Header.
  - **Uptime Kuma Push:** `GET`/`POST` `/api/push/{token}?status=up|down&msg=...&ping=...` (oder `/api/push` mit Bearer); liefert `{"ok":true}` und speichert `ping` als Metrik `ping_ms`.
  - **Eigener Custom-JSON-Metrik-Endpunkt:** `POST /api/v1/heartbeat` mit `Authorization: Bearer <ping_token>` (Fallback `/api/v1/heartbeat/{token}`), striktes Whitelist-JSON-Schema für `status`, `message`, `duration_ms`, `exit_code`, `run_id` und bis zu 50 Metriken (`{value, unit}` oder Skalar/Bool) inkl. sofortiger Schwellwert-Auswertung.
  - **Generischer Webhook:** `GET`/`POST` `/webhook/{token}` (oder `/webhook` mit Bearer) für `application/json`, `application/x-www-form-urlencoded` und `text/plain` (z. B. Synology DSM, TrueNAS, Proxmox VE, Home Assistant) mit optionaler Status-/Metrik-Extraktion und `PingFilterService`.
  - **E-Mail via IMAP:** Pure-PHP-8.5-TLS-IMAP4rev1-Client (ohne `ext-imap`, TLS >= 1.2 + Zertifikatsprüfung, 5s-Zeitbudget, max. 20 Mails/Batch), Zuordnung über Plus-Adressierung (`hb+<token|uuid>@...`) oder Betreff-Token (`[hb:<token>]`, UUID), Absender-Allowlist & Subject/Body-Keywords.
- **Benutzer & 8 Alarmierungskanäle:** Rollenmodell (`Admin` & `Viewer` mit Standort-Zuweisung), benutzerspezifische Alarmierung über **E-Mail (Symfony Mailer mit TLS >= 1.2, regulär & automatischer Fallback)**, **Pushover**, **ntfy** (Cloud & Self-Hosted), **Telegram**, **Gotify**, **Discord (native Embeds)**, **Slack (native Block-Kit-Nachrichten)** und **Generische Webhooks (inkl. HMAC-SHA256-Signatur)**, Scope-Filterung (`all`/`locations`/`devices`), Ruhezeiten (Quiet Hours inkl. Zeitzone & Mitternacht-Übergang), Wiederholungs-Intervalle, idempotenter täglicher Kurzbericht per Mail (`DailyDigestService`) sowie Outbound-Watchdog-Heartbeat (`WatchdogService`).
- **Externer Cron-Trigger (`/cron/run`) & Auto-Pruning:** Ein einzelner `POST /cron/run`-Endpunkt für `cron-job.org` (Bearer-Token in konstanter Zeit `hash_equals`, Brute-Force-Limit `429`, atomarer DB-Mutex `cron_locks` mit 60s-Crash-Recovery, striktes <15s-Zeitbudget, kompakte JSON-Antwort < 1 KB) steuert IMAP-Abruf, Fälligkeitsprüfung (`CheckEvaluatorService`), Watchdog, Tagesbericht, Auto-Pruning (`RetentionService`) und den 1× täglichen Update-/CVE-Check.
- **In-App-Update- & CVE-Erinnerungen (Admin-exklusiv):** Prüft 1× täglich im Cron-Lauf sowie per rate-limitiertem Admin-Endpunkt (`/admin/system-updates*`) alle installierten Composer-Pakete (direkt + transitiv) auf Sicherheits-Advisories sowie direkte Pakete und `PHP_VERSION` gegen harte Host-Allowlist (`packagist.org`, `repo.packagist.org`, `www.php.net`) über `SafeHttpClient` ohne interne Host-/Nutzerdaten. CVEs lösen sofortige Admin-Alarme + 7-Tage-Wiederholung aus; reguläre Minor-/Major-Updates erscheinen konfigurierbar 1× je neuer Version im Admin-Tagesbericht und lassen sich je Version quittieren oder stummschalten (Snooze). Für `Viewer` strikt unsichtbar (`403`).
- **Portables Komplett-Backup:** Alle Daten und Einstellungen liegen in MySQL; eine reine PHP-Engine erstellt passwortgeschützte, verschlüsselte Backups (Argon2id + `libsodium`) für einen nahtlosen Host-Umzug.

### Beispiel: Eigener Custom-JSON-Metrik-Endpunkt (`/api/v1/heartbeat`)

```bash
curl -fsS -X POST "https://hb.example.at/api/v1/heartbeat" \
  -H "Authorization: Bearer <DEVICE_PING_TOKEN>" \
  -H "Content-Type: application/json" \
  -d '{
    "status": "up",
    "message": "Nächtliches Backup erfolgreich",
    "duration_ms": 4210,
    "metrics": {
      "disk_percent": { "value": 74.2, "unit": "%" },
      "raid_status": "ONLINE",
      "backup_ok": true
    }
  }'
```

### Beispiel: Externer Cron-Aufruf (`POST /cron/run`, z. B. via `cron-job.org`)

```bash
curl -fsS -X POST "https://hb.example.at/cron/run" \
  -H "Authorization: Bearer <CRON_BEARER_TOKEN>"
```

---

## Sicherheitsarchitektur

- Orientierung und deterministische Verifikation nach **OWASP ASVS 5.0.0 Level 2**
- **2-Subdomain-Trennung:** Isolierte Ping-/Cron-Subdomain (ohne Session-Cookies/CSRF, lehnt unverschlüsseltes HTTP mit `426` ohne Redirect ab) und eigene, nicht erratbare UI-/Admin-Subdomain (optional mit vorgelagerter `.htpasswd`-Schicht)
- **Zwingende MFA:** Passkeys (WebAuthn/FIDO2 mit `userVerification = required`) sowie Passwort (**Argon2id** + L2-Policy) + **TOTP** (RFC 6238, Einmalverwendung) und Argon2id-gehashte Recovery-Codes
- **Gehärtete Sessions & Header:** `__Host-`-Cookies (`Secure`, `HttpOnly`, `SameSite=Strict`), HSTS (`includeSubDomains`), strikte CSP ohne `unsafe-inline` und ohne externe CDNs, Anti-CSRF, DB-Rate-Limiting, SSRF-geschützter `SafeHttpClient`, AEAD-Verschlüsselung sensibler DB-Felder (`XChaCha20-Poly1305`) und strukturiertes UTC-Audit-Log

---

## Projektstruktur

```text
heartbeat-monitoring/
├── bin/doctrine                    # Doctrine ORM & Migrations CLI
├── config/
│   ├── bootstrap.example.php       # Vorlage für DB-Zugang, APP_MASTER_KEY & Subdomains
│   ├── htaccess/                   # Apache-Vorlagen für 2-Subdomain-Betrieb (+ optional .htpasswd)
│   └── routes.php                  # Stateless Ping-Routen & gehärtete UI-Routen
├── migrations/                     # Versionierte Doctrine-DB-Migrationen (17 Tabellen)
├── public/                         # Apache DocumentRoot (Front-Controller + .htaccess)
├── resources/data/                 # Lokale Passwort-Blocklist (ASVS V6.2.4)
├── src/
│   ├── Adapter/
│   │   ├── Heartbeat/              # 5 modulare Heartbeat-Adapter + HeartbeatAdapterRegistry
│   │   └── Notification/           # 8 modulare Benachrichtigungs-Adapter + NotificationChannelRegistry
│   ├── Application/                # Security & Services (Auth, Device, Filter, Metric, Heartbeat, Notification, Background, Cron, System)
│   ├── Bootstrap/                  # ApplicationFactory & PHP-DI ContainerFactory
│   ├── Domain/                     # 16 Doctrine-ORM-3-Entities (17 Tabellen) & Domain-Enums
│   ├── Http/                       # Controller, HostPolicy, CookieHelper & PSR-15 Middlewares
│   └── Infrastructure/             # Crypto, SafeHttpClient, Pure-PHP-TLS-IMAP, SMTP-TLS-Mailer, Logging, Persistence
├── templates/                      # Twig-Templates (Auto-Escaping, CSP-konform)
└── tests/                          # PHPUnit Unit- & Integrationstests inkl. Test-Doubles
```

---

## Technologie-Stack

- **Backend:** PHP 8.5, Slim 4 (PSR-7/PSR-15), Doctrine ORM 3 (MySQL/MariaDB), `libsodium`, Symfony Mailer, Monolog
- **Frontend:** Twig 3, lokales responsives CSS-Design-System (Dark/Light-Mode, Mobile/Tablet/Desktop), minimales Vanilla-JS (Zero-Build, 100 % lokal)
- **Qualitätssicherung:** PHPUnit 12, PHPStan Level 8 + Strict Rules, `composer audit`

---

## Lokale Entwicklung & Tests (WSL2 / Ubuntu 26.04 LTS)

Voraussetzungen in WSL2 (Ubuntu 26.04 LTS):

```bash
sudo apt update && sudo apt install -y \
  php8.5-cli php8.5-mysql php8.5-sqlite3 php8.5-curl \
  php8.5-mbstring php8.5-xml php8.5-zip php8.5-intl \
  php8.5-bcmath php8.5-gmp composer unzip
```

### Einrichtung & Bootstrap

```bash
# Abhängigkeiten installieren
composer install

# Bootstrap-Konfiguration anlegen (außerhalb des Webroots, niemals in Git einchecken!)
cp config/bootstrap.example.php config/bootstrap.php
chmod 600 config/bootstrap.php

# 256-Bit APP_MASTER_KEY (64 Hex-Zeichen) generieren und in config/bootstrap.php eintragen
php -r "echo bin2hex(random_bytes(32)) . PHP_EOL;"
```

Für den 2-Subdomain-Produktivbetrieb (UI-Subdomain inkl. optionaler `.htpasswd` vs. isolierte Ping-/Cron-Subdomain ohne Redirect) liegen fertige Apache-Vorlagen unter [`config/htaccess/`](config/htaccess/README.md).

### Tests, Statische Analyse & Doctrine CLI

```bash
# Vollständige Prüfung (PHPStan Level 8 + Strict Rules + PHPUnit)
composer check

# Einzeln ausführen
composer analyse
composer test

# Sicherheitsprüfung der Composer-Abhängigkeiten
composer audit

# Doctrine Schema-Validierung gegen SQLite In-Memory inkl. Migrationen
DOCTRINE_MEMORY_SQLITE=1 DOCTRINE_AUTO_MIGRATE=1 php bin/doctrine orm:validate-schema

# Datenbank-Migrationen gegen konfigurierte DB in config/bootstrap.php ausführen
php bin/doctrine migrations:migrate
```

*(Die Anleitung für das World4You-SFTP-Release-Paket inkl. `scripts/build-release.ps1` und Go-Live-Checkliste wird in Phase 7 / T7.2 ergänzt.)*
