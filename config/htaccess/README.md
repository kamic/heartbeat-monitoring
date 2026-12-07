# Apache `.htaccess`-Vorlagen für den 2-Subdomain-Betrieb

Gemäß **ADR-03** und **OWASP ASVS 5.0.0 (`V3.5.4`, `V4.1.2`)** wird die Anwendung produktiv über zwei strikt getrennte Subdomains betrieben:

1. **UI-/Admin-Subdomain** (nicht erratbar, z. B. `ops-<zufall>.deinedomain.at`):
   - Bedient ausschließlich Dashboard, Login, 2FA/Passkeys und Administration.
   - Erzwingt automatischen HTTP→HTTPS-Redirect (`301`/`308`).
   - Kann optional zusätzlich mit einer Apache-`.htpasswd`-Schicht abgesichert werden.
2. **Ping-/Cron-Subdomain** (z. B. `hb.deinedomain.at`):
   - Bedient ausschließlich `/ping/*`, `/api/*`, `/webhook/*` und `/cron/*`.
   - Leitet unverschlüsseltes HTTP **niemals** um, sondern lehnt es hart mit **HTTP `426 Upgrade Required`** ab (`V4.1.2`), damit fehlkonfigurierte Clients sofort auffallen.
   - Verwendet **keine** `.htpasswd`-Schicht und setzt niemals Session-Cookies.

## Welche Vorlage verwenden?

| Hosting-Setup | Vorlage | Einsatzort |
|---|---|---|
| **Beide Subdomains zeigen auf dasselbe `public/`-Verzeichnis** *(Standard auf World4You)* | `two-subdomain-shared-docroot.htaccess.example` | Nach Anpassung der Hostnamen als `public/.htaccess` verwenden |
| **Getrennte DocumentRoots pro Subdomain** | `ui-subdomain.htaccess.example` + `ping-subdomain.htaccess.example` | Jeweils als `.htaccess` im zugehörigen Subdomain-DocumentRoot verwenden |

## Optionale `.htpasswd` erstellen (nur für UI-Subdomain)

Lege die `.htpasswd`-Datei **außerhalb** von `public/` ab (z. B. unter `config/.htpasswd`, `chmod 640`, nicht in Git):

```bash
htpasswd -cB /home/.sites/DEINE_SITE/heartbeat-monitoring/config/.htpasswd admin
```

> **Hinweis:** Let's-Encrypt-Validierungen unter `/.well-known/acme-challenge/` sind in allen Vorlagen explizit von Dotfile-Sperre, Redirect und `.htpasswd` ausgenommen, damit die automatische Zertifikatserneuerung auf Shared-Hosting zuverlässig funktioniert.
