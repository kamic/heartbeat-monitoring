# Heartbeat Monitoring – Zentrales Status-Dashboard

Schlankes, nach **OWASP ASVS 5.0.0 (Level 2)** gehärtetes Status-Dashboard und Dead-Man's-Switch-Monitoring für Heimnetz- und Serversysteme (Home Assistant, NAS, Backup-Jobs, Server) – speziell optimiert für **Shared-Webhosting** (z. B. World4You) ohne Docker, ohne `ext-imap` und ohne dauerhafte Hintergrundprozesse.

> **Status:** Produktiv bereit – **Alle Phasen 0 bis 7 (`T0.1`–`T7.2`)** sind vollständig umgesetzt und deterministisch verifiziert (`PHPStan Level 8 + Strict Rules: 300/300, 0 Fehler`, `PHPUnit: 346 Tests / 5540 Assertions`, OWASP-ASVS-5.0.0-L2-Security-Testsuite, `composer audit: 0 Schwachstellen`, CycloneDX-1.5-SBOM in [`docs/sbom.cdx.json`](docs/sbom.cdx.json), gehärtetes World4You-Release-Build-Skript in [`scripts/build-release.ps1`](scripts/build-release.ps1) und Go-Live-Checkliste in [`docs/world4you-deployment-checklist.md`](docs/world4you-deployment-checklist.md)).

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
| **Phase 6** | Responsives Twig-/CSS-/Vanilla-JS-Design-System (Light/Dark, 38 lokale SVG-Icons, i18n `de.php`, strikte CSP), Übersichts-Dashboard (`/`) inkl. Cron-Indikator & Admin-Update-Banner, Standort-Detail (`/locations/{id}`), Geräte-Detail (`/devices/{id}`) mit serverseitigen SVG-Metrik-Charts (24h/7d/30d), Standort- & Geräte-Formulare inkl. Live-Auto-Slug, deutschem Cron-Übersetzer/Cheatsheet & Filter-Editor, Admin-Seiten (`/admin/settings`, `/admin/system-updates`, `/admin/users`, `/admin/audit-log`, `/admin/backup`), Konto- & Alarmkanal-Verwaltung (`/account`, alle 8 Adapter mit Secret-Maskierung, Ruhezeiten, Passkeys & Sessions), integrierte Hilfeseiten (`/help`) sowie Pure-PHP verschlüsseltes Backup & Host-Umzugs-Restore (`.hbbak`, SQL-Export & `/setup/restore`) | ✅ Erledigt |
| **Phase 7** | Dedizierte OWASP-ASVS-5.0.0-L2-Testsuite (`tests/Security/AsvsComplianceTest.php`), CycloneDX-1.5-SBOM (`docs/sbom.cdx.json`), `composer audit`, World4You-Release-Build-Skript (`scripts/build-release.ps1`) & Go-Live-/Parallelbetriebs-Checkliste (`docs/world4you-deployment-checklist.md`) | ✅ Erledigt |

---

## Funktionsumfang

- **Standorte & Geräte:** Beliebig viele Standorte (datenminimiert: nur Name) mit beliebig vielen Geräten (Name, Aufstellort, Auto-Slug, Beschreibung, einfache Intervalle & Cron-Expressions inkl. deutscher Übersetzung/Cheatsheet, Grace Time, Pause-Modus, Filter- & Metrik-Schwellwertregeln).
- **Modulare Heartbeat-Endpunkte** *(einzeln in `app_settings` aktivierbar; deaktivierte Endpunkte liefern strikt `404`)*:
  - **Healthchecks.io:** `GET`/`POST`/`HEAD` `/ping/{uuid}` & `/ping/{ping_key}/{slug}` inkl. `/start`, `/fail`, `/log`, `/{0..255}`, `?rid=`-Laufzeitberechnung und optionalem `Authorization: Bearer`-Header.
  - **Uptime Kuma Push:** `GET`/`POST` `/api/push/{token}?status=up|down&msg=...&ping=...` (oder `/api/push` mit Bearer); liefert `{"ok":true}` und speichert `ping` als Metrik `ping_ms`.
  - **Eigener Custom-JSON-Metrik-Endpunkt:** `POST /api/v1/heartbeat` mit `Authorization: Bearer <ping_token>` (Fallback `/api/v1/heartbeat/{token}`), striktes Whitelist-JSON-Schema für `status`, `message`, `duration_ms`, `exit_code`, `run_id` und bis zu 50 Metriken (`{value, unit}` oder Skalar/Bool) inkl. sofortiger Schwellwert-Auswertung.
  - **Generischer Webhook:** `GET`/`POST` `/webhook/{token}` (oder `/webhook` mit Bearer) für `application/json`, `application/x-www-form-urlencoded` und `text/plain` (z. B. Synology DSM, TrueNAS, Proxmox VE, Home Assistant) mit optionaler Status-/Metrik-Extraktion und `PingFilterService`.
  - **E-Mail via IMAP:** Pure-PHP-8.5-TLS-IMAP4rev1-Client (ohne `ext-imap`, TLS >= 1.2 + Zertifikatsprüfung, 5s-Zeitbudget, max. 20 Mails/Batch), Zuordnung über Plus-Adressierung (`hb+<token|uuid>@...`) oder Betreff-Token (`[hb:<token>]`, UUID), Absender-Allowlist & Subject/Body-Keywords.
- **Benutzer & 8 Alarmierungskanäle:** Rollenmodell (`Admin` & `Viewer` mit Standort-Zuweisung), benutzerspezifische Alarmierung über **E-Mail (Symfony Mailer mit TLS >= 1.2, modernes `multipart/alternative`-HTML+Klartext-Design im Light-/Dark-Look des Web-UIs mit lokal eingebetteten Inline-CID-Icons, regulär & automatischer Fallback)**, **Pushover**, **ntfy** (Cloud & Self-Hosted), **Telegram**, **Gotify**, **Discord (native Embeds)**, **Slack (native Block-Kit-Nachrichten)** und **Generische Webhooks (inkl. HMAC-SHA256-Signatur)**, lokalisierte Zeitangaben nach Systemzeitzone (`app.timezone`, plus dezente UTC-Referenz), Scope-Filterung (`all`/`locations`/`devices`), Ruhezeiten (Quiet Hours inkl. Zeitzone & Mitternacht-Übergang), Wiederholungs-Intervalle, idempotenter täglicher Kurzbericht per Mail (`DailyDigestService`) sowie Outbound-Watchdog-Heartbeat (`WatchdogService`).
- **Externer Cron-Trigger (`/cron/run`) & Auto-Pruning:** Ein einzelner `POST /cron/run`-Endpunkt für `cron-job.org` (Bearer-Token in konstanter Zeit `hash_equals`, Brute-Force-Limit `429`, atomarer DB-Mutex `cron_locks` mit 60s-Crash-Recovery, striktes <15s-Zeitbudget, kompakte JSON-Antwort < 1 KB) steuert IMAP-Abruf, Fälligkeitsprüfung (`CheckEvaluatorService`), Watchdog, Tagesbericht, Auto-Pruning (`RetentionService`) und den 1× täglichen Update-/CVE-Check. Auffällige Läufe (`>= 5 s`, `partial` oder `skipped_locked`) werden strukturiert inkl. Einzel-Stufen-Laufzeiten sowie `LogSanitizer`-bereinigten Stufen-Fehlermeldungen in `var/log/app-YYYY-MM-DD.log` protokolliert (ohne Log-Spam bei regulären schnellen `ok`-Läufen).
- **In-App-Update- & CVE-Erinnerungen (Admin-exklusiv):** Prüft 1× täglich im Cron-Lauf sowie per rate-limitiertem Admin-Endpunkt (`/admin/system-updates*`) alle installierten Composer-Pakete (direkt + transitiv) auf Sicherheits-Advisories sowie direkte Pakete und `PHP_VERSION` gegen harte Host-Allowlist (`packagist.org`, `repo.packagist.org`, `www.php.net`) über `SafeHttpClient` ohne interne Host-/Nutzerdaten. CVEs lösen sofortige Admin-Alarme + 7-Tage-Wiederholung aus; reguläre Minor-/Major-Updates erscheinen konfigurierbar 1× je neuer Version im Admin-Tagesbericht und lassen sich je Version quittieren oder stummschalten (Snooze). Für `Viewer` strikt unsichtbar (`403`).
- **Responsives Web-UI (100 % lokal, Zero-Build, strikte CSP):**
  - **Übersichts-Dashboard (`/`) & Standorte (`/locations`, `/locations/{id}`):** KPI-Kopfzeile, Cron-Status-Indikator, Admin-exklusives Update-/CVE-Banner, Standort-Karten mit Suche/Statusfilter, Wartungsmodus (Pause) und Standort-Ping-Key-Verwaltung (nur Admin).
  - **Geräte-Detailseite (`/devices/{id}`):** Status-Banner, aktuelle Metrik-Karten, rein serverseitig generierte SVG-Verlaufsdiagramme (24 Std. / 7 Tage / 30 Tage inkl. Schwellwert-Linien), 50er Ping-/Event-Historie, Metrik-Schwellwertregeln (inkl. Inline-Bearbeitung), kopierbare Endpunkt-URLs & Beispiel-Befehle je aktiviertem Adapter sowie Pause-/Test-Ping-Aktionen.
  - **Standort- & Geräte-Formulare (`/locations/new`, `/devices/new`, `.../edit`):** Kontextbezogene Hilfetexte an jedem Feld, Live-Auto-Slug mit Server-Dubletten-Check, Intervall-Auswahl (Einfach vs. Cron-Expression mit IANA-Zeitzone, Live-Übersetzung auf Deutsch & klickbarem Cheatsheet) sowie Ping-Filterregeln-Editor.
  - **Admin-Verwaltung (`/admin/settings`, `/admin/system-updates`, `/admin/users`, `/admin/audit-log`, `/admin/backup`):** Zentrale Systemeinstellungen inkl. Endpunkt-Toggles, SMTP-/IMAP-/Watchdog-Tests, Cron-Token-Rotation mit Re-Auth (`V7.5.1`) und strikter HTML-Secret-Maskierung; Update-/CVE-Übersicht mit Filter-Toggles, „Jetzt prüfen“ & Quittieren/Snooze; Benutzer- & Standort-Verwaltung inkl. globalem Notfall-Session-Widerruf (`V7.4.4`); paginiertes, schreibgeschütztes Sicherheits-Audit-Log; Pure-PHP Backup & Restore.
  - **Konto & persönliche Alarmkanäle (`/account`):** Profil/E-Mail, Passwortwechsel, TOTP & WebAuthn-Passkeys, aktive Sitzungen inkl. gezieltem Widerruf (`V7.5.2`), Ruhezeiten (Quiet Hours) & Tagesbericht-Opt-in sowie CRUD + Test-Versand für alle 8 Benachrichtigungsadapter mit Secret-Maskierung und IDOR-geschütztem Scope.
  - **Integrierte Hilfeseiten (`/help`):** Login-geschützte In-App-Dokumentation mit dynamisch generierten, escaped URL-Beispielen und kopierbaren Code-Vorlagen für `cron-job.org`, Migration von `healthchecks.io` & Uptime Kuma, Custom JSON Metric API (inkl. fertiger Bash-, PowerShell-, Python- und Home-Assistant-`rest_command`-Skripte), E-Mail-Heartbeats via TLS-IMAP sowie Passkeys/2FA & Notfall-Recovery.
- **Portables Pure-PHP-Komplett-Backup & Host-Umzug (`/admin/backup` & `/setup/restore`):** Alle Daten und Einstellungen liegen in MySQL; eine reine PHP-Engine (ohne `mysqldump`/`exec()`) erzeugt passwortgeschützte, kryptografisch authentifizierte Komplett-Archive (`.hbbak`, Argon2id 64 MiB + `libsodium` XChaCha20-Poly1305 AEAD mit Header-AAD, Gzip-Dekompressionsschutz max. 50/100 MiB, RFC-6266-Download-Header) sowie optionalen SQL-Export mit Sicherheitswarnung (beides hinter Re-Auth `V7.5.1`). Beim Restore im Admin-UI oder im `/setup`-Assistenten auf einem frischen Host (optional mit neu generiertem 256-Bit-`APP_MASTER_KEY`) werden alle DB-Geheimnisse automatisch auf den neuen Host-Master-Key umgeschlüsselt.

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

Ein fertiges, abhängigkeitsfreies Linux-Cron-Skript (`LC_ALL=C`, Env-Datei `/etc/heartbeat-monitor.env` mit `chmod 600`, Token-Übergabe über `curl -K -` ohne `ps`-Leak, CPU/Load/RAM/Swap/Disk/Inodes/Uptime/Prozesse + optionale Auto-Erkennung für CPU-Temp, `systemd`, `apt`, `docker` und `mdraid`) liegt unter [`scripts/linux-heartbeat-metrics.sh`](scripts/linux-heartbeat-metrics.sh) und steht zusätzlich in `/help/custom-api` zum Kopieren bereit.

Für **QNAP QTS NAS-Systeme** gibt es zusätzlich die QNAP-spezifische, BusyBox-kompatible Variante [`scripts/qnap-heartbeat-metrics.sh`](scripts/qnap-heartbeat-metrics.sh) (persistente Ablage unter `/share/CACHEDEV1_DATA/.qpkg/heartbeat-monitor/` & `/etc/config/crontab`, Hardware-Sensoren via `getsysinfo` wie CPU-/System-/HDD-Temperatur, Lüfter-RPM & SMART-Fehler, automatische Erkennung aller Daten-Volumes, RAID/Container Station sowie gecachte Firmware- & App-Center-Update-Prüfung via `getcfg`/`qpkg_cli` & QNAP-Update-XML).

**Empfehlung bei mehreren Servern (Crontab-Jitter / Lastverteilung):** Damit nicht alle Clients exakt zur selben Sekunde (`:00`) pingen (wichtig bei Shared-Hosting-Prozesslimits), empfiehlt sich ein fester Host-Offset oder zufälliger Jitter im Cron-Job sowie bei Mehr-Minuten-Intervallen eine Minutenstaffelung (`0-59/5`, `1-59/5`, `2-59/5`, …):

```cron
SHELL=/bin/bash
# Empfohlen: deterministischer Host-Offset (0-44 s, konstanter Abstand, identisch auf allen Servern ausrollbar)
*/5 * * * * root sleep $(( 0x$(hostname | md5sum | cut -c1-4) \% 45 )) && /usr/bin/flock -n /run/heartbeat-metrics.lock /usr/local/bin/heartbeat-metrics.sh

# Alternative: zufälliger Jitter (POSIX-sicher ohne bash/%-Escaping; Grace-Period >= Intervall + max. Jitter wählen)
*/5 * * * * root sleep $(shuf -i 0-45 -n 1) && /usr/bin/flock -n /run/heartbeat-metrics.lock /usr/local/bin/heartbeat-metrics.sh
```

*(Bei `systemd`-Timern statt `crontab` lässt sich der deterministische Offset nativ über `RandomizedDelaySec=45s` + `FixedRandomDelay=true` setzen.)*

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
├── bin/
│   ├── doctrine                    # Doctrine ORM & Migrations CLI
│   └── generate-sbom               # Deterministischer CycloneDX-1.5-SBOM-Generator (`composer sbom`)
├── config/
│   ├── bootstrap.example.php       # Vorlage für DB-Zugang, APP_MASTER_KEY & Subdomains
│   ├── htaccess/                   # Apache-Vorlagen für 2-Subdomain-Betrieb (+ optional .htpasswd)
│   └── routes.php                  # Stateless Ping-Routen & gehärtete UI-Routen
├── docs/
│   ├── sbom.cdx.json               # CycloneDX 1.5 Software Bill of Materials (ASVS V15.1.2)
│   └── world4you-deployment-checklist.md  # World4You Go-Live-, Security- & Parallelbetriebs-Checkliste
├── migrations/                     # Versionierte Doctrine-DB-Migrationen (17 Tabellen)
├── public/                         # Apache DocumentRoot (Front-Controller, .htaccess & lokale Assets: CSS, JS, SVG-Sprite)
├── resources/
│   ├── data/                       # Lokale Passwort-Blocklist (ASVS V6.2.4)
│   └── lang/de.php                 # Deutsche Sprachdatei (i18n-fähig)
├── scripts/
│   ├── build-release.ps1           # Gehärtetes SFTP-Release-Build-Skript (--no-dev + Post-Build-Audit)
│   ├── dev-up.sh                   # Ein-Befehl-Startskript für lokale WSL-Testumgebung (SQLite + Migrationen + PHP-Server)
│   ├── linux-heartbeat-metrics.sh  # Fertiges Linux-Cron-Skript für POST /api/v1/heartbeat (Systemmetriken ohne jq/Python)
│   └── qnap-heartbeat-metrics.sh   # QNAP-QTS-Metrik- & Update-Cron-Skript (getsysinfo, Volumes, RAID, FW-/QPKG-Updates)
├── src/
│   ├── Adapter/
│   │   ├── Heartbeat/              # 5 modulare Heartbeat-Adapter + HeartbeatAdapterRegistry
│   │   └── Notification/           # 8 modulare Benachrichtigungs-Adapter + NotificationChannelRegistry
│   ├── Application/                # Security & Services (Account, Auth, Backup, Dashboard, Device, Filter, Metric, Heartbeat, Notification, Background, Cron, Help, System)
│   ├── Bootstrap/                  # ApplicationFactory & PHP-DI ContainerFactory
│   ├── Domain/                     # 16 Doctrine-ORM-3-Entities (17 Tabellen) & Domain-Enums
│   ├── Http/                       # Controller, HostPolicy, CookieHelper & PSR-15 Middlewares
│   ├── Infrastructure/             # Crypto, SafeHttpClient, Pure-PHP-TLS-IMAP, SMTP-TLS-Mailer, Logging, Persistence
│   └── View/                       # AppTwigExtension, Translator, SvgIconRegistry & SvgMetricChartBuilder
├── templates/                      # CSP-konforme Twig-Templates (layout, auth, setup, dashboard, locations, devices, admin, account, help, mail)
├── tests/                          # PHPUnit Unit-, Integrations- & OWASP-ASVS-5.0.0-L2-Security-Tests (`tests/Security/AsvsComplianceTest.php`)
└── tools/
    ├── dev-router.php              # Lokaler PHP-Built-in-Server-Router für statische Assets (nicht im Release-Paket)
    └── preflight/index.php         # Eigenständiger Webspace-Pre-Flight-Check (Single-File, nicht im Release-Paket)
```

---

## Technologie-Stack

- **Backend:** PHP 8.5, Slim 4 (PSR-7/PSR-15), Doctrine ORM 3 (MySQL/MariaDB), `libsodium`, Symfony Mailer, Monolog
- **Frontend:** Twig 3, lokales responsives CSS-Design-System (Dark/Light-Mode, Mobile/Tablet/Desktop), minimales Vanilla-JS (Zero-Build, 100 % lokal)
- **Qualitätssicherung:** PHPUnit 13, PHPStan Level 8 + Strict Rules, `composer audit`

---

## Lokale Entwicklung & Tests (WSL2 / Ubuntu 26.04 LTS)

### 1. Voraussetzungen in WSL2 (einmalig auf einem neuen Rechner)

```bash
sudo apt update && sudo apt install -y \
  git unzip composer \
  php8.5-cli php8.5-mysql php8.5-sqlite3 php8.5-curl \
  php8.5-mbstring php8.5-xml php8.5-zip php8.5-intl \
  php8.5-bcmath php8.5-gmp
```

### 2. Repository von GitHub holen (manuell)

> **Hinweis:** Das Startskript [`scripts/dev-up.sh`](scripts/dev-up.sh) lädt das GitHub-Repository **nicht** selbst herunter (`git clone` / `git pull` führst du selbst aus). Sobald das Repository lokal vorhanden ist, übernimmt das Skript jedoch automatisch `composer install`, die Dev-Konfiguration, SQLite-Datenbank, alle 17 Doctrine-Migrationen und den lokalen Webserver.

- **Neu einrichten (frischer Rechner / frisches WSL2):**
  ```bash
  git clone https://github.com/kamic/heartbeat-monitoring.git
  cd heartbeat-monitoring
  ```
  *(Tipp: Ein Klon direkt im WSL-Linux-Dateisystem, z. B. `~/heartbeat-monitoring`, ist spürbar schneller als unter `/mnt/c/...`.)*
- **Bestehende lokale Kopie aktualisieren:**
  ```bash
  git pull origin master
  ```

### 3. Lokale Testumgebung mit einem Befehl starten

```bash
# Direkt in WSL2 (im Projektordner):
./scripts/dev-up.sh

# Oder direkt aus Windows PowerShell (im Projektordner):
wsl ./scripts/dev-up.sh
```

Das Skript [`scripts/dev-up.sh`](scripts/dev-up.sh) erledigt automatisch alle Schritte:
1. Prüft PHP `>= 8.5` und alle benötigten Erweiterungen (`pdo_sqlite`, `sodium`, `openssl`, `curl`, `mbstring`, `intl`, `bcmath`, `gmp`, `fileinfo`, `zlib`).
2. Installiert bei Bedarf automatisch alle Composer-Abhängigkeiten (`vendor/`) via `composer install`.
3. Erzeugt (falls noch nicht vorhanden) eine lokale Dev-`config/bootstrap.php` (`chmod 600`, Single-Host-Modus für `localhost`, zufälliger 256-Bit-Master-Key, SQLite-Datenbank `var/dev.sqlite`). Eine manuell angelegte eigene `config/bootstrap.php` wird **niemals** überschrieben.
4. Führt automatisch alle Doctrine-Migrationen (`17` Tabellen) aus.
5. Startet den PHP-8.5-Entwicklungsserver inkl. [`tools/dev-router.php`](tools/dev-router.php) (liefert lokale CSS-/JS-/SVG-Assets korrekt aus und blockiert Dotfiles wie `/.htaccess`) auf `http://127.0.0.1:8080`.

Danach im Windows-Browser öffnen:
- **Beim allerersten Start:** **`http://localhost:8080/setup`** → ersten Administrator anlegen (mind. 12 Zeichen Passwort), sofort TOTP-Authenticator einrichten und Recovery-Codes notieren.
- **Bei jedem weiteren Start:** **`http://localhost:8080/login`** (angelegte Daten bleiben in `var/dev.sqlite` erhalten).
- **Beenden:** **`Strg + C`** im Terminal.

#### Wichtige Befehle im Alltag

| Ziel | Befehl |
|---|---|
| Normal starten (Daten bleiben erhalten) | `wsl ./scripts/dev-up.sh` |
| Auf anderem Port starten (falls 8080 belegt ist) | `wsl ./scripts/dev-up.sh --port 8081` |
| **Komplett zurücksetzen** (leere DB, `/setup` frisch testen) | `wsl ./scripts/dev-up.sh --reset` |
| Mit ausführlichen PHP-Fehlermeldungen starten | `wsl ./scripts/dev-up.sh --debug --fresh-config` |
| Nur Umgebung & Migrationen vorbereiten (ohne Server) | `wsl ./scripts/dev-up.sh --no-server` |
| Neuesten Stand von GitHub holen | `git pull origin master` |

#### Lokal Pings & `/cron/run` testen (während `dev-up.sh` läuft)

In einem zweiten Terminal lassen sich Heartbeats und der Cron-Evaluator direkt gegen `localhost:8080` ausprobieren:

```bash
# Beispiel-Heartbeat-Ping (UUID aus der Geräte-Detailseite kopieren)
curl -i "http://localhost:8080/ping/<UUID>"

# Manueller Cron-Durchlauf (Bearer-Token unter http://localhost:8080/admin/settings)
curl -i -X POST "http://localhost:8080/cron/run" \
  -H "Authorization: Bearer <DEIN_CRON_TOKEN>"
```

> **Sicherheitshinweis:** Die automatisch erzeugte `config/bootstrap.php` und `var/dev.sqlite` sind über `.gitignore` gesperrt und werden durch [`scripts/build-release.ps1`](scripts/build-release.ps1) automatisch aus jedem Produktionspaket ausgeschlossen.

### Manuelle Einrichtung & Bootstrap (z. B. für lokale MySQL-DB)

Falls du lokal lieber gegen eine eigene MySQL-/MariaDB-Instanz statt SQLite testen möchtest:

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

# Sicherheitsprüfung der Composer-Abhängigkeiten & SBOM-Erzeugung (CycloneDX 1.5)
composer audit
composer sbom

# Doctrine Schema-Validierung gegen SQLite In-Memory inkl. Migrationen
DOCTRINE_MEMORY_SQLITE=1 DOCTRINE_AUTO_MIGRATE=1 php bin/doctrine orm:validate-schema

# Datenbank-Migrationen gegen konfigurierte DB in config/bootstrap.php ausführen
php bin/doctrine migrations:migrate
```

---

## World4You Release-Build & Go-Live

### Webspace-Vorabprüfung (Pre-Flight-Check)

Vor dem ersten Deployment steht unter [`tools/preflight/index.php`](tools/preflight/index.php) eine vollständig eigenständige Single-File-Diagnose (ohne `vendor/`-Abhängigkeiten) bereit:

1. `tools/preflight/index.php` per SFTP vorübergehend in den Ziel-Webspace hochladen und im Browser per HTTPS aufrufen.
2. Die strukturierte Auswertung prüft PHP `>= 8.5.0`, alle benötigten Erweiterungen (`pdo_mysql`, `sodium`, `openssl`, `curl`, `mbstring`, `intl`, `bcmath`, `gmp`, `fileinfo`, `zlib` usw.), Live-Kryptografie-Selbsttests (Argon2id, `libsodium` AEAD, `zlib`-Streaming-Inflate, TLS-Sockets, cURL-HTTPS) sowie sicherheitsrelevante `php.ini`-Einstellungen (`display_errors`, `memory_limit`, `max_execution_time`, `upload_max_filesize`, `disable_functions`).
3. **Wichtig:** Nach dem Test die Pre-Flight-`index.php` unbedingt wieder vom Webspace löschen bzw. durch das produktive Release ersetzen (`scripts/build-release.ps1` schließt `tools/` automatisch vom Produktivpaket aus).

### Produktions-Release-Paket bauen

Für den produktiven SFTP-Upload auf World4You stehen zwei funktionsgleiche Release-Skripte bereit – nativ für **WSL / Linux** ([`scripts/build-release.sh`](scripts/build-release.sh)) sowie für **Windows PowerShell** ([`scripts/build-release.ps1`](scripts/build-release.ps1)). Beide erzeugen ein strikt auf Produktionsdateien reduziertes Release-Paket (ohne das lokale Entwickler-`vendor/` zu verändern) und verwenden automatisch den aktuellen lokalen Git-Tag als Version (`git describe --tags --exact-match` → `git describe --tags` → Fallback `YYYYMMDD-HHMMSS-<sha>`):

```bash
# In WSL2 (empfohlen, besonders wenn das Repo direkt im WSL-Dateisystem liegt):
./scripts/build-release.sh

# Direkt in einen beliebigen Windows-Host-Ordner exportieren (WSL- oder Windows-Pfad möglich):
./scripts/build-release.sh --output /mnt/c/Users/<DEIN_USER>/Desktop/Releases
./scripts/build-release.sh --output 'C:\Users\<DEIN_USER>\Desktop\Releases' --zip-only

# Version explizit überschreiben & vorab PHPStan + PHPUnit (`composer check`) ausführen:
./scripts/build-release.sh --version v1.0.0 --with-checks
```

```powershell
# Alternative unter Windows PowerShell:
.\scripts\build-release.ps1
.\scripts\build-release.ps1 -Version v1.0.0 -OutputRoot C:\Temp\Releases
```

Beide Skripte prüfen vorab `composer audit --no-dev --abandoned=report`, kopieren ausschließlich freigegebene Produktionsdateien (Allowlist), installieren Abhängigkeiten mit `--no-dev --optimize-autoloader --classmap-authoritative` (in WSL schnell im isolierten Linux-`/tmp`), verifizieren die Abwesenheit von `.git`, `tests/`, `tools/`, `.agents/`, `config/bootstrap.php`, `.env`, `.htpasswd` sowie Dev-Paketen und erzeugen im Zielordner (Standard `dist/`):

- `heartbeat-monitoring-<version>/` *(entpackter SFTP-Upload-Ordner; entfällt bei `--zip-only`)*
- `heartbeat-monitoring-<version>.zip` *(POSIX-kompatibles ZIP-Archiv mit Forward-Slashes)*
- `heartbeat-monitoring-<version>.zip.sha256` *(SHA-256-Prüfsumme)*
- `heartbeat-monitoring-<version>.manifest.json` *(Build-Manifest inkl. Migrations-Hashes)*

### Laufende Produktions-Updates per SFTP (ohne Daten-/Konfigurationsverlust)

Für reguläre Code- und Abhängigkeits-Updates auf einer laufenden World4You-Instanz (ohne Datenbank-/Schema-Änderungen) stehen zwei funktionsgleiche SFTP-Update-Skripte bereit – [`scripts/deploy-update.sh`](scripts/deploy-update.sh) (WSL/Linux) und [`scripts/deploy-update.ps1`](scripts/deploy-update.ps1) (Windows PowerShell). Sie arbeiten mit reinem **SFTP (Staging-Swap)** ohne SSH-Zwang:

- **Strikt geschützt (niemals im Upload, niemals überschrieben/gelöscht):** MySQL-Datenbank (alle Benutzer, MFA, Geräte, Heartbeats, Metriken, Einstellungen), `config/bootstrap.php`, `config/.htpasswd`, `public/.htaccess` und `var/log/*`.
- **Automatisches Datei-Delta-Update & Staging-Swap:** Vergleicht SHA-256-Dateihashes gegen das Remote-Manifest `var/.deployed-release.json` (`files`) und überträgt standardmäßig **nur geänderte/neue Dateien** ins Staging-Verzeichnis (`var/deploy-staging/stage-<ts>-<ver>/`), bevor sie per SFTP-`rename` live geschaltet und `var/cache/twig` + `var/cache/doctrine` invalidiert werden (0 Änderungen = sauberer Skip). Bei fehlender Baseline (einmalig beim ersten Update), `> 200` geänderten Dateien (z. B. Composer-Upgrade) oder explizitem `--full` / `-Full` erfolgt automatisch ein atomarer Full-Swap aller Ordner. `--rollback` / `-Rollback` unterstützt sowohl Delta-Backups (`rollback-manifest.json`) als auch Full-Swap-Backups automatisch.
- **Breaking-Change-Schutz:** Vergleicht `migrations/*.php`-Hashes gegen `var/.deployed-release.json` am Server und bricht bei neuen/geänderten Migrationen automatisch ab (Override erst nach `.hbbak`-Backup per `--allow-migrations`).
- **Konfigurationsdatei `.deploy.env` (optional, empfohlen):** Vorlage [`.deploy.env.example`](.deploy.env.example) als `.deploy.env` ins Projekt-Root kopieren (ist in `.gitignore`, wird niemals committet oder ins Release gebaut). Beide Skripte laden `.deploy.env` automatisch (Override via `--config` / `-Config`; CLI-Parameter überschreiben stets Config-Werte). Passwort-/Secret-Keys werden aktiv abgelehnt (`ASVS V13.3.1`).
- **ASVS-konforme Authentifizierung:** Bewusst **kein** Klartext-Passwort-Parameter; unterstützt SSH-Key (`-i` / `-IdentityFile` bzw. `DEPLOY_IDENTITY_FILE`) oder interaktive OpenSSH-Passwortabfrage.
- **SFTP-Log-Download (`--download-logs` / `-DownloadLogs`):** Eigenständiger Modus zum Herunterladen der Produktions-App-Logs (`<RemoteDir>/var/log/`) und optionaler Server-/PHP-Logs (`DEPLOY_SERVER_LOG_DIR` / `--server-log-dir`) in das bereits git-ignorierte lokale Verzeichnis `var/log/remote/{app,server}/` (mit `--logs-scope all|app|server`, `--logs-dir` und `--dry-run`, ohne Remote-Dateien zu löschen).
- **Webspace-Wipe / Werkszustand (`--wipe-remote` / `-WipeRemote`):** Entfernt alle Dateien & Unterordner inkl. Dotfiles (`config/bootstrap.php`, `public/.htaccess`, `.htpasswd`, `var/log/*`, `var/deploy-backups/*`) per reinem SFTP (Bottom-Up), sodass `<RemoteDir>` als leeres Verzeichnis verbleibt. Mit optionalem `--with-db-reset` / `-WithDbReset` wird zuvor automatisch der DB-Vollreset ausgeführt. Zweistufig geschützt durch Installations-Marker-Prüfung, ausdrückliche Sicherungswarnung für `config`/`.htaccess` und interaktive Quittierung `WIPE`.

```bash
# Mit `.deploy.env` im Projekt-Root entfallen --host, --user, --remote-dir, -i, --ping-host usw.:
./scripts/deploy-update.sh --dry-run
./scripts/deploy-update.sh --allow-migrations
./scripts/deploy-update.sh --db-status
./scripts/deploy-update.sh --download-logs               # App- & ggf. Server-Logs nach var/log/remote/
./scripts/deploy-update.sh --download-logs --logs-scope app --dry-run
./scripts/deploy-update.sh --wipe-remote --with-db-reset --dry-run   # Werkszustand-Vorschau (DB + Webspace)

# 0. Einmaliges Erst-Deployment in ein frisches/leeres Zielverzeichnis (inkl. 2-Subdomain .htaccess):
./scripts/deploy-update.sh --initial --host sftp.world4you.com --user ftp12345 \
  -i ~/.ssh/id_ed25519 --remote-dir /home/.sites/123/site456/heartbeat-monitoring \
  --ui-host ops-example.deinedomain.at --ping-host hb.deinedomain.at --dry-run

# 1. Zuerst immer Vorschau (Dry-Run) ohne Server-Zugriff:
./scripts/deploy-update.sh --host sftp.world4you.com --user ftp12345 \
  --remote-dir /home/.sites/123/site456/heartbeat-monitoring --dry-run

# 2. Live-Update mit SSH-Key & Health-Check:
./scripts/deploy-update.sh --host sftp.world4you.com --user ftp12345 \
  -i ~/.ssh/id_ed25519 --remote-dir /home/.sites/123/site456/heartbeat-monitoring \
  --health-url https://ops-example.deinedomain.at/login

# 2b. Live-Update MIT neuen DB-Migrationen (führt Migrationen nach Swap automatisch via HTTPS-Einmal-Token aus):
./scripts/deploy-update.sh --host sftp.world4you.com --user ftp12345 \
  -i ~/.ssh/id_ed25519 --remote-dir /home/.sites/123/site456/heartbeat-monitoring \
  --allow-migrations --ping-host hb.deinedomain.at

# 2c. Eigenständige DB-Wartung ohne SSH / phpMyAdmin (SFTP-Einmal-Token + HTTPS):
./scripts/deploy-update.sh --db-status --host sftp.world4you.com --user ftp12345 \
  --remote-dir /home/.sites/123/site456/heartbeat-monitoring --ping-host hb.deinedomain.at
./scripts/deploy-update.sh --db-migrate --host sftp.world4you.com --user ftp12345 \
  --remote-dir /home/.sites/123/site456/heartbeat-monitoring --ping-host hb.deinedomain.at
./scripts/deploy-update.sh --db-reset --host sftp.world4you.com --user ftp12345 \
  --remote-dir /home/.sites/123/site456/heartbeat-monitoring --ping-host hb.deinedomain.at

# 3. Im Notfall sofortiges Rollback auf den vorherigen Stand (liegt in var/deploy-backups/):
./scripts/deploy-update.sh --host sftp.world4you.com --user ftp12345 \
  -i ~/.ssh/id_ed25519 --remote-dir /home/.sites/123/site456/heartbeat-monitoring \
  --rollback prev-20261210-203000-v0.3
```

```powershell
# Äquivalent unter Windows PowerShell (OpenSSH sftp.exe):
.\scripts\deploy-update.ps1 -DryRun                      # nutzt .deploy.env automatisch
.\scripts\deploy-update.ps1 -DownloadLogs                # lädt Logs nach var\log\remote\
.\scripts\deploy-update.ps1 -WipeRemote -WithDbReset -DryRun  # Werkszustand-Vorschau (DB + Webspace)
.\scripts\deploy-update.ps1 -HostName sftp.world4you.com -User ftp12345 `
  -RemoteDir /home/.sites/123/site456/heartbeat-monitoring -DryRun
```

### `.hbbak`-Backup lokal auf Funktionalität testen (`E-016`)

Mit [`scripts/verify-backup.sh`](scripts/verify-backup.sh) lässt sich jede verschlüsselte `.hbbak`-Backup-Datei lokal unter WSL gegen eine isolierte temporäre SQLite-Datenbank (echte Doctrine-Migrationen + echter `RestoreService`, ohne `config/bootstrap.php` oder `var/dev.sqlite` anzutasten) prüfen:

```bash
# 1. Integritäts-, Entschlüsselungs-, Schema-, FK- & Secret-Prüfung (Passphrase wird verdeckt abgefragt):
./scripts/verify-backup.sh /pfad/zu/heartbeat-backup.hbbak

# 2. Zusätzlich isolierten lokalen Test-Server starten, um die wiederhergestellte Instanz im Browser durchzuklicken:
./scripts/verify-backup.sh /pfad/zu/heartbeat-backup.hbbak --serve --port 8081

# 3. Direkt aus Windows PowerShell (Windows-Pfade werden per wslpath automatisch konvertiert):
wsl ./scripts/verify-backup.sh "C:\Users\mkain\Downloads\heartbeat-backup.hbbak" --serve
```

### Automatisierte Multi-Cloud-Backups (`/admin/backup`, `E-017`–`E-019`)

Unter **Admin → Backup & Restore** lassen sich beliebig viele Cloud-Speicherziele parallel einrichten, über den **Bearbeiten**-Button in der Aktionen-Spalte nachträglich anpassen (ohne gespeicherte Secrets neu eingeben zu müssen) und nach Zeitplan (täglich oder wöchentlich in `app.timezone` über `/cron/run`) automatisch mit verschlüsselten `.hbbak`-Komplettarchiven versorgen:

- **Unterstützte Provider (reines `ext-curl` über `SafeHttpClient`, 0 schwere SDKs):**
  - **Google Drive** (OAuth2 mit In-App-„Verbinden“-Button, Least-Privilege-Scope `https://www.googleapis.com/auth/drive.file`, optionaler Zielordner-Name wird von der App automatisch angelegt oder bestehende App-Ordner-ID unter „Erweitert“)
  - **S3-kompatibel** (AWS Signature Version 4: AWS S3, Cloudflare R2, Backblaze B2, Hetzner Object Storage, MinIO)
  - **WebDAV** (HTTPS Basic Auth: Nextcloud, ownCloud, Hetzner Storage Box, Strato HiDrive)
  - **Dropbox** (OAuth2 mit In-App-„Verbinden“-Button oder manuellem Refresh-Token)
- **Sicherheit & Betrieb:** Alle Zugangsdaten (`cloud_backup_targets.config_enc`) und die Backup-Passphrase (`app_settings`) werden ausschließlich libsodium-AEAD-verschlüsselt gespeichert, beim `.hbbak`-Restore automatisch mitumgeschlüsselt und niemals im Klartext an die UI zurückgegeben. Pro Lauf wird das Archiv einmalig erzeugt, mit Fehler-Isolation an alle aktiven Ziele hochgeladen, je Ziel automatisch rotiert (`retention_count`, 1–365) und bei Fehlern per System-E-Mail an alle aktiven Admins gemeldet.

Die vollständige Schritt-für-Schritt-Anleitung für 2-Subdomain-Setup, Let's Encrypt, optionale `.htpasswd`, `config/bootstrap.php`, `cron-job.org`, Qualys SSL Labs und den **2–4-wöchigen Parallelbetrieb neben `healthchecks.io`** befindet sich in [`docs/world4you-deployment-checklist.md`](docs/world4you-deployment-checklist.md).

---

## Hinweis zur KI-gestützten Entwicklung

Teile dieses Projekts (Code, Tests und Dokumentation) wurden mithilfe von KI-gestützten Entwicklungsassistenten erstellt und überarbeitet. Architektur, Anforderungen, Sicherheitskonzept sowie die finale Prüfung und Freigabe liegen beim Autor. Alle Änderungen werden automatisiert durch statische Analyse (`PHPStan Level 8 + Strict Rules`), automatisierte Test-Suiten (`PHPUnit`) sowie Prüfungen entlang **OWASP ASVS 5.0.0 (Level 2)** verifiziert.

## Lizenz

Dieses Projekt steht unter der **MIT-Lizenz** – siehe [`LICENSE`](LICENSE) für Details.

