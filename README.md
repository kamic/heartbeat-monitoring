# Heartbeat Monitoring – Zentrales Status-Dashboard

Schlankes, nach **OWASP ASVS 5.0.0 (Level 2)** gehärtetes Status-Dashboard und Dead-Man's-Switch-Monitoring für Heimnetz- und Serversysteme (Home Assistant, NAS, Backup-Jobs, Server) – speziell optimiert für **Shared-Webhosting** (z. B. World4You) ohne Docker oder dauerhafte Hintergrundprozesse.

> **Status:** In aktiver Entwicklung (strukturierter, modularer Aufbau nach atomarem Umsetzungsplan).

---

## Funktionsumfang (Zielbild)

- **Standorte & Geräte:** Beliebig viele Standorte (datenminimiert: nur Name) mit beliebig vielen Geräten (Name, Aufstellort, Auto-Slug, Beschreibung, einfache Intervalle & Cron-Expressions inkl. Cheatsheet/Übersetzung, Grace Time, Filter-Regeln).
- **Modulare Heartbeat-Endpunkte** *(einzeln in den Einstellungen aktivierbar)*:
  - `healthchecks.io`-kompatibel (`/ping/{uuid}` sowie `/ping/{standort_ping_key}/{slug}` mit `/start`, `/fail`, `/log`, `/{exit_code}`)
  - `Uptime Kuma Push`-kompatibel (`/api/push/{token}`)
  - Eigener dokumentierter **JSON-Metrik-Endpunkt** (`/api/v1/heartbeat`) für Zusatzmetriken (Speicherplatz, RAID, Systemlast, Temperatur etc.) inkl. optionaler Schwellwert-Alarme
  - Generischer Webhook (`/webhook/{token}`)
  - E-Mail-Heartbeats über IMAP
- **Benutzer & Alarmierungskanäle:** Rollenmodell (`Admin` & `Viewer` mit Standort-Zuweisung), benutzerspezifische Alarmierung über **E-Mail (regulär & automatischer Fallback)**, **Pushover**, **ntfy**, **Telegram**, **Gotify**, **Discord**, **Slack** und **Generische Webhooks**, Ruhezeiten (Quiet Hours), Pause-/Wartungsmodus, täglicher Kurzbericht per Mail sowie Outbound-Watchdog-Heartbeat.
- **Externer Cron-Trigger:** Ausfallerkennung, IMAP-Abruf, Watchdog, Tagesbericht und Auto-Pruning über einen abgesicherten HTTP-Endpunkt (`/cron/run`, ausgelegt für `cron-job.org`).
- **Portables Komplett-Backup:** Alle Daten und Einstellungen liegen in MySQL; eine reine PHP-Engine erstellt passwortgeschützte, verschlüsselte Backups (Argon2id + `libsodium`) für einen nahtlosen Host-Umzug.

---

## Sicherheitsarchitektur

- Orientierung und deterministische Verifikation nach **OWASP ASVS 5.0.0 Level 2**
- **2-Subdomain-Trennung:** Isolierte Ping-/Cron-Subdomain (ohne Session-Cookies, lehnt unverschlüsseltes HTTP ab) und eigene, nicht erratbare UI-/Admin-Subdomain (optional mit vorgelagerter `.htpasswd`-Schicht)
- **Zwingende MFA:** Passkeys (WebAuthn/FIDO2 mit User-Verification) sowie Passwort (**Argon2id**) + **TOTP** (RFC 6238, Einmalverwendung) und gehashte Recovery-Codes
- **Gehärtete Sessions & Header:** `__Host-`-Cookies (`Secure`, `HttpOnly`, `SameSite=Strict`), HSTS (`includeSubDomains`), strikte CSP ohne `unsafe-inline` und ohne externe CDNs, Anti-CSRF, Rate-Limiting, SSRF-geschützter Outbound-HTTP-Client und strukturiertes UTC-Audit-Log

---

## Technologie-Stack

- **Backend:** PHP 8.5, Slim 4 (PSR-7/PSR-15), Doctrine ORM 3 (MySQL/MariaDB), `libsodium`
- **Frontend:** Twig 3, lokales responsives CSS-Design-System (Dark/Light-Mode, Mobile/Tablet/Desktop), minimales Vanilla-JS (Zero-Build, 100 % lokal)
- **Qualitätssicherung:** PHPUnit, PHPStan (Level 8), `composer audit`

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

# Doctrine Schema-Validierung gegen SQLite In-Memory inkl. Migrationen
DOCTRINE_MEMORY_SQLITE=1 DOCTRINE_AUTO_MIGRATE=1 php bin/doctrine orm:validate-schema

# Datenbank-Migrationen gegen konfigurierte DB in config/bootstrap.php ausführen
php bin/doctrine migrations:migrate
```

*(Die Anleitung für das World4You-SFTP-Release-Paket inkl. `scripts/build-release.ps1` und Go-Live-Checkliste wird nach Fertigstellung der Kernmodule ergänzt.)*
