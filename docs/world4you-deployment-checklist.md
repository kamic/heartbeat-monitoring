# World4You Deployment-, Go-Live- & Parallelbetriebs-Checkliste

Diese Checkliste begleitet das gehärtete Erst-Deployment, die Sicherheitsabnahme nach **OWASP ASVS 5.0.0 Level 2** sowie den **2–4-wöchigen Parallelbetrieb** neben `healthchecks.io` auf einem **World4You Linux Shared-Webhosting** (Apache, PHP 8.5, MySQL/MariaDB).

---

## 1. Lokale Release-Vorbereitung & Paketbau

- [ ] **Qualitäts- & Sicherheitsprüfung lokal erfolgreich:**
  ```bash
  wsl composer check
  wsl composer audit --no-dev --abandoned=report
  wsl composer sbom
  ```
  Erwartung: PHPStan Level 8 (`0 Fehler`), PHPUnit (`100 % grün`), `composer audit` (`0 Schwachstellen`, `0 verwaiste Pakete`), aktuelle `docs/sbom.cdx.json`.
- [ ] **SFTP-Release-Paket erstellen** (Version wird automatisch aus dem lokalen Git-Tag übernommen und ist per `--version` / `-Version` überschreibbar):
  ```bash
  # In WSL2 (empfohlen; --output akzeptiert auch Windows-Pfade, z. B. für SFTP-Upload unter Windows):
  ./scripts/build-release.sh --with-checks --output /mnt/c/Users/<DEIN_USER>/Desktop/Releases
  ```
  ```powershell
  # Alternative in Windows PowerShell:
  .\scripts\build-release.ps1 -Version v1.0.0
  ```
  Ergebnis im Zielordner (Standard `dist/`, durch `.gitignore` vom Repository ausgeschlossen):
  - `heartbeat-monitoring-<version>/` (entpackter SFTP-Upload-Ordner; entfällt bei `--zip-only`)
  - `heartbeat-monitoring-<version>.zip` (POSIX-ZIP mit Forward-Slashes)
  - `heartbeat-monitoring-<version>.zip.sha256` (SHA-256-Prüfsumme)
  - `heartbeat-monitoring-<version>.manifest.json` (Build-Protokoll)
- [ ] **Paket-Integrität bestätigt:** Das Build-Skript hat das Post-Build-Audit mit **0 Verstößen** bestanden (kein `.git`, keine `tests/`, kein `.agent-workspace/`, kein `config/bootstrap.php`, keine `.env`/`.htpasswd`, keine Dev-Pakete wie `phpunit`/`phpstan`, keine lokalen Caches/Logs).

---

## 2. World4You Kundenbereich: PHP 8.5, Pre-Flight-Check & Datenbank

- [ ] **PHP-Version prüfen/setzen:** Im World4You Kundenbereich → *Webspace* → *PHP-Einstellungen* auf **PHP 8.5** umstellen.
- [ ] **Webspace-Pre-Flight-Check durchführen (`tools/preflight/index.php`):**
  - Die eigenständige Single-File-Diagnose [`tools/preflight/index.php`](../tools/preflight/index.php) (benötigt kein `vendor/`) per SFTP vorübergehend in das Ziel-Webroot hochladen und im Browser per HTTPS aufrufen.
  - Die strukturierte Auswertung prüft live:
    1. **PHP-Laufzeit:** PHP `>= 8.5.0`, 64-Bit, SAPI & UTC-Zeit
    2. **Erforderliche Erweiterungen:** `pdo`, `pdo_mysql`, `sodium`, `openssl`, `curl`, `mbstring`, `intl`, `bcmath`, `gmp`, `fileinfo`, `zlib`, `json`, `hash`, `dom`, `xml`, `ctype`, `filter` sowie optional `Zend OPcache`
    3. **Kryptografie- & Funktions-Selbsttests:** `random_bytes`, `PASSWORD_ARGON2ID`, `libsodium` XChaCha20-Poly1305 AEAD, `zlib`-Streaming-Inflate, TLS-Sockets (`tls`/`ssl`), cURL-HTTPS und `disable_functions`
    4. **`php.ini`-Härtung & Limits:** `display_errors = Off` (`V13.4.2`), `allow_url_include = Off`, `memory_limit >= 128M`, `max_execution_time >= 30 s`, `upload_max_filesize`/`post_max_size >= 50M`
    5. **Webserver & HTTPS:** Aktive HTTPS-Verbindung, Apache-Hinweise & Schreibrechte
  - Erst fortfahren, wenn **0 Fehler** gemeldet werden (eventuelle Hinweise wie `memory_limit`/`display_errors` im World4You-Panel nachschärfen).
  - **Wichtig (OWASP ASVS `V13.4.2` / `V13.4.5`):** Die temporäre `tools/preflight/index.php` nach erfolgreichem Check **unbedingt wieder vom Webspace löschen** (bzw. beim SFTP-Upload durch `public/index.php` ersetzen)!
- [ ] **MySQL/MariaDB-Datenbank anlegen:**
  - Neue dedizierte Datenbank (Charset `utf8mb4`, Collation `utf8mb4_unicode_ci`) erstellen.
  - Dedizierten Datenbank-Benutzer mit zufälligem Passwort (mind. 24 Zeichen) anlegen und sicher im Passwortmanager speichern.
  - Hostnamen (z. B. `mysqlsvrXX.world4you.com`), DB-Name und Benutzername notieren.

---

## 3. 2-Subdomain-Architektur & Let's Encrypt (ADR-03 / ASVS `V3.5.4`, `V4.1.2`)

Die Anwendung trennt Browser-UI/Admin strikt von den maschinellen Heartbeat-/Cron-Endpunkten:

| Rolle | Beispiel-Hostname | Zielverzeichnis (DocumentRoot) | HTTP-Verhalten | `.htpasswd` |
|---|---|---|---|---|
| **UI-/Admin-Subdomain** | `ops-<zufall>.deinedomain.at` *(nicht erratbar!)* | `/.../heartbeat-monitoring/public` | Automatischer `301`-Redirect HTTP → HTTPS | Optional **ja** |
| **Ping-/Cron-Subdomain** | `hb.deinedomain.at` | `/.../heartbeat-monitoring/public` *(oder getrenntes DocRoot)* | **Kein** Redirect → hartes **HTTP `426 Upgrade Required`** bei Klartext | **Niemals!** |

- [ ] **Beide Subdomains im World4You Kundenbereich anlegen** und das DocumentRoot jeweils auf das Unterverzeichnis `public/` der Anwendung zeigen lassen (niemals auf das Projekt-Hauptverzeichnis!).
- [ ] **Let's Encrypt TLS** für **beide** Subdomains aktivieren und warten, bis gültige Zertifikate ausgestellt sind.
- [ ] **Wichtig bei World4You-HTTPS-Weiterleitung:** Falls im World4You-Panel eine globale „HTTPS erzwingen“-Option existiert, diese für die **Ping-/Cron-Subdomain deaktiviert lassen**, damit Apache + `HostIsolationMiddleware` Klartext-Pings gezielt mit **HTTP `426`** statt einem stillen `301`-Redirect ablehnen können (`V4.1.2`). Die UI-Subdomain leitet über `public/.htaccess` automatisch auf HTTPS um.

---

## 4. SFTP-Upload, Apache `.htaccess` & Dateiberechtigungen

- [ ] **Upload außerhalb des Webroots:**
  - *Variante A (empfohlen – automatisiertes Erst-Deployment per SFTP inkl. 2-Subdomain-`.htaccess`):*
    ```bash
    ./scripts/deploy-update.sh --initial --host <HOST> --user <USER> \
      --remote-dir /home/.sites/DEINE_SITE/heartbeat-monitoring \
      --ui-host ops-<zufall>.deinedomain.at --ping-host hb.deinedomain.at
    ```
    *(PowerShell-Äquivalent: `.\scripts\deploy-update.ps1 -Initial -HostName <HOST> -User <USER> -RemoteDir ... -UiHost ... -PingHost ...`; bricht automatisch ab, falls bereits eine Installation existiert, und legt `var/.deployed-release.json` direkt für spätere Updates an.)*
  - *Variante B (manueller SFTP-Upload):* Gesamten Inhalt von `dist/heartbeat-monitoring-<version>/` per SFTP in das Anwendungsverzeichnis hochladen (z. B. `/home/.sites/DEINE_SITE/heartbeat-monitoring/`), sodass **nur** `/home/.sites/DEINE_SITE/heartbeat-monitoring/public/` über HTTP(S) erreichbar ist. Sicherstellen, dass eine zuvor hochgeladene Pre-Flight-`index.php` vollständig entfernt bzw. durch das produktive `public/index.php` ersetzt wurde.
- [ ] **2-Subdomain-`.htaccess` aktivieren:**
  - Vorlage [`config/htaccess/two-subdomain-shared-docroot.htaccess.example`](../config/htaccess/two-subdomain-shared-docroot.htaccess.example) (bei gemeinsamem `public/`-DocumentRoot) bzw. [`ui-subdomain.htaccess.example`](../config/htaccess/ui-subdomain.htaccess.example) + [`ping-subdomain.htaccess.example`](../config/htaccess/ping-subdomain.htaccess.example) (bei getrennten DocumentRoots) kopieren.
  - Die Platzhalter-Hostnamen (`ops-example.deinedomain.at` und `hb.deinedomain.at`) exakt durch die eigenen beiden Subdomains ersetzen.
  - Als `public/.htaccess` auf dem Server speichern.
- [ ] **Schutzdateien verifizieren:**
  - `config/.htaccess` (`Require all denied`) vorhanden
  - `var/.htaccess` (`Require all denied`) vorhanden
- [ ] **Dateirechte (SFTP/SSH):**
  - Verzeichnisse `var/cache/` und `var/log/` für PHP beschreibbar (`chmod 750` bzw. `770`, je nach World4You-Benutzer/Gruppe).
  - Übrige Quellcode-Dateien nur lesbar (`644` Dateien / `755` Ordner, `bin/doctrine` optional `750`).

---

## 5. `config/bootstrap.php` & optionale `.htpasswd` (ASVS `V13.3.1`, `V13.4.2`)

- [ ] **256-Bit-Master-Key erzeugen** (64 Hex-Zeichen, kryptografisch zufällig):
  ```bash
  php -r "echo bin2hex(random_bytes(32)) . PHP_EOL;"
  ```
  Schlüssel sofort im Passwortmanager sichern!
- [ ] **`config/bootstrap.php` anlegen** (basierend auf [`config/bootstrap.example.php`](../config/bootstrap.example.php)):
  - `'environment' => 'production'`
  - `'debug' => false` *(zwingend! Anwendung bricht sonst fail-closed ab)*
  - `'app_master_key' => '<64-Hex-Zeichen>'`
  - `'hosts'`:
    - `'ui_host' => 'ops-<zufall>.deinedomain.at'`
    - `'ping_host' => 'hb.deinedomain.at'`
    - `'single_host_mode' => false`
    - `'require_https' => true`
  - `'database'`: World4You-MySQL-Host, Port `3306`, `dbname`, `user`, `password`, `charset => 'utf8mb4'`
- [ ] **Dateirechte härten:** `chmod 600 config/bootstrap.php` (niemals in `public/` ablegen, niemals in Git einchecken!).
- [ ] **Optional – vorgelagerte `.htpasswd`-Schicht nur auf UI-Subdomain (ADR-03):**
  - Passwortdatei außerhalb von `public/` anlegen (`chmod 640`):
    ```bash
    htpasswd -cB /home/.sites/DEINE_SITE/heartbeat-monitoring/config/.htpasswd admin
    ```
  - Den auskommentierten `<If "%{HTTP_HOST} =~ /^ops-...` Block in `public/.htaccess` aktivieren und den absoluten Pfad zu `config/.htpasswd` eintragen.
  - Verifizieren: `/.well-known/acme-challenge/` und die Ping-/Cron-Subdomain bleiben zwingend **ohne** `.htpasswd`.

---

## 6. Erst-Einrichtung (`/setup`) oder Host-Umzug (`/setup/restore`)

- [ ] **Datenbank-Migrationen (ohne SSH / ohne phpMyAdmin):**
  - *Variante A (automatisch beim Erst-Setup):* Erfolgt beim Aufruf von `/setup` (bzw. `/setup/restore`) automatisch gegen die leere MySQL-Datenbank.
  - *Variante B (reines SFTP + HTTPS über `deploy-update.sh`/`.ps1`, `E-006`):*
    - DB- & Migrationsstatus prüfen: `./scripts/deploy-update.sh --db-status --host ... --user ... --remote-dir ... --ping-host hb.deinedomain.at`
    - Ausstehende Migrationen ausführen: `./scripts/deploy-update.sh --db-migrate --host ... --user ... --remote-dir ... --ping-host hb.deinedomain.at` (läuft bei Updates mit `--allow-migrations --ping-host ...` auch automatisch direkt nach dem Swap)
    - Abgebrochenes/unvollständiges Erst-Setup sauber zurücksetzen: `./scripts/deploy-update.sh --db-reset --host ... --user ... --remote-dir ... --ping-host hb.deinedomain.at` *(bei bereits abgeschlossenem Setup blockiert der Server automatisch mit HTTP 409; Voll-Reset erfordert explizites `--force-reset-db` + Eingabe von `RESET`)*
  - *Variante C (mit SSH):* Im Projektverzeichnis `php bin/doctrine migrations:migrate --no-interaction` ausführen.
- [ ] **Erst-Setup abschließen:**
  - Im Browser `https://ops-<zufall>.deinedomain.at/setup` aufrufen (oder `/setup/restore`, falls ein bestehendes `.hbbak`-Archiv eingespielt wird).
  - Ersten Administrator mit starkem Passwort (mind. 12 Zeichen, Passwortmanager) anlegen.
  - **MFA sofort abschließen:** TOTP-Authenticator-App einrichten, zusätzlich **Passkey (WebAuthn/FIDO2)** unter `/account` registrieren und die **10 Einmal-Recovery-Codes** sicher offline / im Passwortmanager hinterlegen.
- [ ] **Setup-Sperre prüfen:** Nach Abschluss des Setups muss `https://ops-<zufall>.deinedomain.at/setup` (und `/setup/restore`) dauerhaft **HTTP `404`** zurückgeben.

---

## 7. System-Konfiguration & Endpunkte (`/admin/settings`)

- [ ] **Minimalprinzip bei Endpunkten (`V13.4.5`):** Nur die tatsächlich genutzten Heartbeat-Adapter aktivieren (z. B. Healthchecks.io, Custom JSON Metric API, ggf. Uptime Kuma / Webhook / E-Mail-IMAP). Deaktivierte Endpunkte liefern strikt `404`.
- [ ] **SMTP (TLS) einrichten & testen:** SMTP-Server, Port (`587` STARTTLS oder `465` SMTPS), Zugangsdaten und Absenderadresse eintragen → **„Test-E-Mail senden“** prüfen (Zustellung + SPF/DKIM-Sauberkeit).
- [ ] **Optional – E-Mail-Heartbeats (TLS-IMAP):** Dediziertes Postfach mit TLS >= 1.2 konfigurieren → **„IMAP-Verbindung testen“** erfolgreich.
- [ ] **Outbound-Watchdog konfigurieren:** Eigenen externen Dead-Man's-Switch (z. B. einen einzelnen verbleibenden Check auf `healthchecks.io`, Intervall 10–15 Min) als Watchdog-URL eintragen und **„Watchdog testen“** ausführen. So fällt sofort auf, falls der eigene World4You-Webspace oder `cron-job.org` jemals ausfallen sollte.
- [ ] **Tagesbericht & Retention prüfen:** Zeitzone (z. B. `Europe/Vienna`), Versandzeit für den täglichen Kurzbericht und Aufbewahrungsfristen (Pings, Metriken, Logs; Audit-Log mind. 30 Tage) konfigurieren.
- [ ] **In-App-Update- & CVE-Prüfung (ADR-14):** Unter `/admin/system-updates` die Benachrichtigungsfilter (Minor/Major/CVE-Wiederholung) prüfen und einmal **„Jetzt prüfen“** ausführen.
- [ ] **Persönliche Alarmkanäle (`/account`):** Mindestens einen Push-Kanal (z. B. Pushover, ntfy, Telegram, Discord, Slack) plus E-Mail-Fallback einrichten, Ruhezeiten (Quiet Hours) konfigurieren und jeweils **Test-Benachrichtigung** auslösen.

---

## 8. `cron-job.org` einrichten (`POST /cron/run`)

- [ ] Unter `/admin/settings` den aktuellen **Cron-Bearer-Token** kopieren (bei Bedarf vorher neu rotieren).
- [ ] Bei [cron-job.org](https://cron-job.org/) einen neuen Cronjob anlegen:
  - **Titel:** `Heartbeat Monitoring Evaluator`
  - **URL:** `https://hb.deinedomain.at/cron/run` *(zwingend die Ping-/Cron-Subdomain über HTTPS!)*
  - **Ausführungsplan:** alle **1 Minute** (oder alle 2–5 Minuten, je nach gewünschter Reaktionszeit)
  - **Request-Methode:** `POST`
  - **Erweitert → Header:** `Authorization` = `Bearer <CRON_BEARER_TOKEN>`
  - **Timeout:** `30 Sekunden` *(internes Zeitbudget begrenzt jeden Durchlauf auf < 15 s; 30 s fangen kurzzeitige Shared-Hosting-Verzögerungen ab)*
  - **Benachrichtigung bei Fehlschlag:** Aktivieren – empfohlen nach **3 aufeinanderfolgenden Fehlschlägen** (verhindert Fehlalarme bei täglichen World4You-Webserver-Reloads, z. B. ca. 02:15 MEZ; echte Ausfälle werden nach ~3–6 Min gemeldet)
- [ ] **Ersten Lauf verifizieren:**
  - `cron-job.org` meldet **HTTP `200 OK`** und eine Antwortgröße **< 1 KB** (JSON mit `"ok": true`).
  - Im Dashboard (`/`) wechselt der **Cron-Status-Indikator** auf **Aktiv (Grün)**.

---

## 9. Sicherheits- & Go-Live-Abnahme (OWASP ASVS 5.0.0 L2)

Alle folgenden Prüfungen direkt gegen die produktive World4You-Instanz ausführen:

- [ ] **Qualys SSL Labs Test (`V12.1.2`):**
  - `https://www.ssllabs.com/ssltest/` für **beide** Subdomains (`ops-<zufall>.deinedomain.at` und `hb.deinedomain.at`) ausführen → Ziel: **Grade A oder A+** (TLS 1.2/1.3, kein TLS 1.0/1.1, gültige Zertifikatskette, HSTS aktiv).
- [ ] **Host-Isolation & HTTP-426-Prüfung (`V3.5.4`, `V4.1.2`):**
  ```bash
  # 1. Klartext-HTTP auf Ping-/Cron-Subdomain muss 426 (KEIN 301/302-Redirect!) liefern:
  curl -i "http://hb.deinedomain.at/cron/run"

  # 2. UI-Routen auf Ping-/Cron-Subdomain müssen 404 liefern:
  curl -i "https://hb.deinedomain.at/login"

  # 3. Ping-/Cron-Routen auf UI-Subdomain müssen 404 liefern:
  curl -i "https://ops-<zufall>.deinedomain.at/ping/test"

  # 4. Ungültiger/fehlender Cron-Bearer-Token muss 401 liefern:
  curl -i -X POST "https://hb.deinedomain.at/cron/run"

  # 5. TRACE-Methode muss 405 liefern (V13.4.4):
  curl -i -X TRACE "https://ops-<zufall>.deinedomain.at/"

  # 6. Direkter Zugriff auf geschützte Pfade/Dotfiles muss 403/404 liefern (V13.4.1):
  curl -i "https://ops-<zufall>.deinedomain.at/.htaccess"
  curl -i "https://ops-<zufall>.deinedomain.at/config/bootstrap.php"
  ```
- [ ] **Security-Header verifizieren (`V3.4.1`–`V3.4.6`):**
  ```bash
  curl -sI "https://ops-<zufall>.deinedomain.at/login"
  # Auch direkt von Apache abgewiesene Pfade (404/403) müssen HSTS & Cache-Control: no-store senden:
  curl -i "https://ops-<zufall>.deinedomain.at/api"
  ```
  Pflicht-Header in der Antwort:
  - `Strict-Transport-Security: max-age=31536000; includeSubDomains` *(auch auf Apache-404/403-Antworten)*
  - `Content-Security-Policy` ohne `unsafe-inline`/`unsafe-eval` und mit `frame-ancestors 'none'; object-src 'none'; base-uri 'none'`
  - `X-Content-Type-Options: nosniff`
  - `Referrer-Policy: same-origin` *(auf der UI-Subdomain; `no-referrer` auf der Ping-/Cron-Subdomain)*
  - `X-Frame-Options: DENY`
  - `Cross-Origin-Opener-Policy: same-origin`
  - `Cross-Origin-Embedder-Policy: require-corp`
  - `Cross-Origin-Resource-Policy: same-origin`
  - `Cache-Control: no-store, no-cache, must-revalidate` *(auf dynamischen Antworten & Apache-Fehlerseiten; statische Assets `public, max-age=86400`)*
  - **Kein** `X-Powered-By`
  - *Hinweis für Updates:* Da `public/.htaccess` durch das Update-Skript bewusst geschützt bleibt, müssen Änderungen an den Vorlagen unter `config/htaccess/` nach einem Release manuell in die produktive `public/.htaccess` übernommen werden.
- [ ] **Session-Cookie prüfen (`V3.3.1`–`V3.3.4`):** Nach dem Login im Browser-DevTools kontrollieren, dass das Session-Cookie `__Host-hb_session` die Flags `Secure`, `HttpOnly`, `SameSite=Strict`, `Path=/` und **kein** `Domain`-Attribut trägt.
- [ ] **Erstes verschlüsseltes Komplett-Backup erzeugen:** Unter `/admin/backup` ein `.hbbak`-Archiv herunterladen und das gewählte Backup-Passwort im Passwortmanager sichern.

---

## 10. 2–4 Wochen Parallelbetrieb zu `healthchecks.io` & Cutover-Plan

Um Fehlkonfigurationen, Hosting-Eigenheiten oder verpasste Alarme sicher auszuschließen, läuft die neue Instanz **2 bis 4 Wochen parallel** zu `healthchecks.io`:

### Woche 1 – Grundbetrieb & Doppel-Pings aufbauen
- [ ] Alle Standorte und Geräte im neuen Dashboard anlegen (bei identischen Intervallen/Grace Times wie auf `healthchecks.io`).
- [ ] Clients (Home Assistant, NAS, Proxmox, Backup-Jobs, Server) so erweitern, dass sie **sowohl** an `healthchecks.io` **als auch** an `https://hb.deinedomain.at/...` senden (bei Healthchecks-kompatiblen Clients genügt eine zweite `curl`-Zeile bzw. ein paralleler Aufruf; bei neuen Metrik-Jobs direkt `/api/v1/heartbeat` nutzen).
- [ ] Optional: Bestehende E-Mail-Benachrichtigungen per Weiterleitung/BCC an das IMAP-Postfach spiegeln.
- [ ] Prüfen: Alle Geräte wechseln auf **UP**, Metrik-Charts füllen sich, der tägliche Kurzbericht trifft zuverlässig ein.

### Woche 2 – Alarmierungs- & Ausfall-Parität testen
- [ ] Mindestens einen kontrollierten Test-Ausfall (z. B. Test-Gerät oder pausierten Job) auf beiden Systemen provozieren und vergleichen:
  - Auslösezeitpunkt (`DOWN`) inkl. Grace Time
  - Push-Zustellung & Ruhezeiten (Quiet Hours inkl. Mitternacht-Übergang)
  - Automatischer E-Mail-Fallback (kurzzeitig ungültiges Ziel bei einem Test-Push-Kanal prüfen)
  - Recovery-Meldung (`DOWN → UP`)
- [ ] `cron-job.org`-Verlauf und `var/log/app-YYYY-MM-DD.log` kontrollieren: Keine unerwarteten Timeouts (> 15 s), `5xx`-Antworten oder `cron.run.slow`/`cron.run.partial`/`cron.run.skipped_locked`-Warnungen.
- [ ] Outbound-Watchdog kontrollieren: Externe Watchdog-Instanz empfängt regelmäßige Lebenszeichen.

### Woche 3 – Disaster-Recovery-Drill (Host-Umzugs-Probe)
- [ ] Aktuelles produktives `.hbbak`-Backup unter `/admin/backup` herunterladen.
- [ ] Lokal (z. B. in WSL2 gegen eine frische SQLite-/MySQL-Testdatenbank mit **neuem** `app_master_key`) über `/setup/restore` wiederherstellen.
- [ ] Verifizieren: Login inkl. 2FA funktioniert, alle Standorte/Geräte/Metrik-Regeln/Alarmkanäle/Einstellungen sind vollständig vorhanden und alle umgeschlüsselten Secrets (SMTP/IMAP/Alarmkanäle) sind intakt.

### Woche 4 – Abnahme & Cutover
- [ ] **Abnahmekriterien für den Cutover erfüllt:**
  - Mindestens **14 aufeinanderfolgende Tage** ohne ungeklärten Ausfall von `/cron/run` oder des Outbound-Watchdogs
  - **100 % Alarm-Parität** gegenüber `healthchecks.io` bei echten und provozierten Ereignissen
  - Erfolgreicher `.hbbak`-Restore-Drill durchgeführt
  - `/admin/audit-log` ohne unerklärte Anomalien oder wiederkehrende Fehler
- [ ] **Cutover durchführen:**
  - Alte `healthchecks.io`-URLs schrittweise aus den produktiven Clients entfernen.
  - **Empfehlung:** Einen einzigen externen `healthchecks.io`-Check dauerhaft als **Outbound-Watchdog** behalten, der von der eigenen World4You-Instanz alle 10–15 Minuten angepingt wird.

---

## 11. Laufender Wartungs- & Update-Betrieb (ASVS `V15.1.1`, `V15.2.3`)

- [ ] **Reaktion auf In-App-CVE-Alarme:** Kritische/hohe Schwachstellen innerhalb von **48 Stunden**, mittlere innerhalb von **14 Tagen** beheben (`composer update`, `composer check`, `composer audit`, `composer sbom`, neues Release via `./scripts/build-release.sh` oder `.\scripts\build-release.ps1` bauen).
- [ ] **Monatliches Wartungsfenster:** Reguläre Minor-/Patch-Updates sowie PHP-Version im World4You-Panel prüfen.
- [ ] **SFTP-Update-Ablauf (empfohlen – automatisierter SFTP-Staging-Swap):**
  1. Optional einmalig `.deploy.env.example` als `.deploy.env` ins Projekt-Root kopieren (in `.gitignore`, keine Passwörter speichern), damit Verbindungsdaten nicht bei jedem Aufruf übergeben werden müssen.
  2. Vorab ein `.hbbak`-Backup über `/admin/backup` herunterladen.
  3. Vorschau ohne Server-Änderung prüfen:
     - WSL: `./scripts/deploy-update.sh --dry-run` (oder explizit mit `--host`/`--user`/`--remote-dir`)
     - PowerShell: `.\scripts\deploy-update.ps1 -DryRun` (oder explizit mit `-HostName`/`-User`/`-RemoteDir`)
  4. Live-Update ausführen (ohne `--dry-run`, mit `-i <SSH-KEY>` oder interaktiver Passwortabfrage sowie optional `--health-url https://ops-.../login`). Sobald `var/.deployed-release.json` ein SHA-256-Dateimanifest enthält, werden automatisch nur geänderte/neue Dateien per Delta-Staging übertragen (`--full` / `-Full` für erzwungenen Full-Swap; automatischer Full-Swap bei fehlender Baseline oder `> 200` Änderungen). `config/bootstrap.php`, `config/.htpasswd`, `public/.htaccess`, `var/log/*` und die MySQL-Datenbank bleiben unangetastet; `var/cache/twig` & `var/cache/doctrine` werden automatisch invalidiert; bei neuen DB-Migrationen stoppt das Skript automatisch (`--allow-migrations` nur nach Backup).
  5. Falls neue Migrationen enthalten sind: mit `--allow-migrations` + `--ping-host` (bzw. `DEPLOY_PING_HOST`) werden Migrationen direkt nach dem Swap ausgeführt, alternativ `php bin/doctrine migrations:migrate --no-interaction` (via SSH) ausführen.
  6. Im Notfall sofortiges Rollback via `--rollback <prev-name>` aus `var/deploy-backups/` (erkennt Delta- & Full-Swap-Backups automatisch).
  7. Funktion von UI, `/cron/run` und Watchdog kurz verifizieren.
- [ ] **Produktions-Logs per SFTP herunterladen (`E-014`):**
  - WSL: `./scripts/deploy-update.sh --download-logs` (optional `--logs-scope all|app|server`, `--server-log-dir <PFAD>`, `--logs-dir <PFAD>`, `--dry-run`)
  - PowerShell: `.\scripts\deploy-update.ps1 -DownloadLogs` (optional `-LogsScope all|app|server`, `-ServerLogDir <PFAD>`, `-LogsDir <PFAD>`, `-DryRun`)
  - Lädt App-Logs (`<RemoteDir>/var/log/`) nach `var/log/remote/app/` und (falls `DEPLOY_SERVER_LOG_DIR` gesetzt) Webserver-/PHP-Logs nach `var/log/remote/server/`, ohne Remote-Dateien zu verändern (`var/log/` ist git-ignoriert).
- [ ] **Webspace komplett zurücksetzen / Werkszustand (`E-015`, unwiderruflich!):**
  - **Vorab manuell sichern:** `config/bootstrap.php`, `public/.htaccess`, ggf. `config/.htpasswd`, `.hbbak`-Backup und Logs (`--download-logs`).
  - Nur Webspace-Dateien leeren: `./scripts/deploy-update.sh --wipe-remote` bzw. `.\scripts\deploy-update.ps1 -WipeRemote`
  - Webspace **und** Datenbank komplett zurücksetzen: `./scripts/deploy-update.sh --wipe-remote --with-db-reset` bzw. `.\scripts\deploy-update.ps1 -WipeRemote -WithDbReset`
  - Geschützt durch Installations-Marker-Prüfung, Warnhinweis zu `config`/`.htaccess` und Quittierung `WIPE`; `<RemoteDir>` bleibt als leeres Verzeichnis bestehen (danach erneutes `--initial` möglich).
- [ ] **Alternativ (manueller SFTP-Upload):** Neues Release-Paket via `./scripts/build-release.sh --output /mnt/c/...` (oder `.\scripts\build-release.ps1 -Version vX.Y.Z`) bauen und per SFTP einspielen — dabei **`config/bootstrap.php`**, **`config/.htpasswd`** und die angepasste **`public/.htaccess`** auf dem Server **nicht überschreiben**!
