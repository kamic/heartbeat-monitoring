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

*(Installations-, Test- und Deployment-Befehle werden mit dem Aufbau von `composer.json` und dem Release-Skript ergänzt.)*
