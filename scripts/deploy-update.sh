#!/usr/bin/env bash
# ==============================================================================
# Heartbeat Monitoring – Sicheres SFTP-Produktions-Update & Rollback (WSL/Linux)
# ==============================================================================
# Aktualisiert eine laufende World4You-Produktionsinstanz per reinem SFTP
# (ohne SSH-Zwang) mittels Staging-Swap, ohne Benutzerdaten, Datenbank ode
# instanz-spezifische Konfiguration anzutasten:
#
#   Strikt geschützt (NIEMALS im Upload, NIEMALS überschrieben/gelöscht):
#     - MySQL-Datenbank (Benutzer, MFA, Geräte, Heartbeats, Metriken, Settings)
#     - config/bootstrap.php (DB-Zugangsdaten & APP_MASTER_KEY)
#     - config/.htpasswd     (optionaler Basic-Auth-Schutz)
#     - public/.htaccess     (individuelle 2-Subdomain- & HSTS-Regeln)
#     - var/log/*            (Produktions-Logs)
#     - var/deploy-backups/* (Rollback-Sicherungen)
#
#   Sicherheits- & Betriebsmerkmale (OWASP ASVS 5.0.0 V13.3.1, V13.4.1, V13.4.2, V15.2.3):
#     - Kein Klartext-Passwort als CLI-Parameter (SSH-Key via -i oder interaktive
#       OpenSSH-Passwortabfrage; keine Secrets in Shell-History oder `ps`).
#     - Automatischer Migrations-Schutz über `var/.deployed-release.json`:
#       bricht bei neuen/geänderten `migrations/*.php` mit Exit-Code 2 ab
#       (Override erst nach `.hbbak`-Backup mit `--allow-migrations`).
#     - Unterbrechungsfreier Upload nach `var/deploy-staging/stage-<ts>-<ver>/`:
#       automatisch im schnellen Datei-Delta-Modus (via SHA-256-Manifest in
#       `var/.deployed-release.json`) oder atomarem Full-Swap (`--full`, fehlende
#       Baseline oder > 200 geänderte Dateien) inkl. Cache-Invalidierung
#       (`var/cache/twig` & `var/cache/doctrine`).
#     - Vorheriger Stand landet in `var/deploy-backups/prev-<ts>-<ver>/` für
#       sofortiges `--rollback <prev-name>` (Delta- & Full-Swap-kompatibel).
#
# Beispiele:
#   # Vorschau (Dry-Run) – baut aktuelles Git-Tag-Release & zeigt SFTP-Plan:
#   ./scripts/deploy-update.sh --host sftp.world4you.com --user ftp12345 \
#     --remote-dir /home/.sites/123/site456/heartbeat-monitoring --dry-run
#
#   # Live-Update mit SSH-Key & anschließendem Health-Check:
#   ./scripts/deploy-update.sh --host sftp.world4you.com --user ftp12345 \
#     -i ~/.ssh/id_ed25519 --remote-dir /home/.sites/123/site456/heartbeat-monitoring \
#     --health-url https://ops-example.deinedomain.at/login
#
#   # Notfall-Rollback auf vorherigen Stand:
#   ./scripts/deploy-update.sh --host sftp.world4you.com --user ftp12345 \
#     -i ~/.ssh/id_ed25519 --remote-dir /home/.sites/123/site456/heartbeat-monitoring \
#     --rollback prev-20261210-203000-v0.2
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

SFTP_HOST=""
SFTP_USER=""
SFTP_PORT="22"
REMOTE_DIR=""
IDENTITY_FILE=""
CONFIG_FILE=""
CONFIG_EXPLICIT=0
RELEASE_DIR=""
VERSION=""
WITH_CHECKS=0
SKIP_AUDIT=0
ALLOW_MIGRATIONS=0
DRY_RUN=0
INITIAL_DEPLOY=0
UI_HOST=""
PING_HOST=""
ROLLBACK_NAME=""
HEALTH_URL=""
SIMULATE_DEPLOYED_JSON=""
SIMULATE_ROLLBACK_MANIFEST=""
FORCE_FULL=0
DELTA_MAX_FILES=200
DB_ACTION=""
FORCE_RESET_DB=0
YES_FORCE_RESET_DB=0
DOWNLOAD_LOGS=0
LOGS_SCOPE="all"
SERVER_LOG_DIR=""
LOCAL_LOG_DIR=""
WIPE_REMOTE=0
WITH_DB_RESET=0
YES_WIPE_REMOTE=0

CLI_HOST=0
CLI_USER=0
CLI_PORT=0
CLI_REMOTE_DIR=0
CLI_IDENTITY_FILE=0
CLI_UI_HOST=0
CLI_PING_HOST=0
CLI_HEALTH_URL=0
CLI_SERVER_LOG_DIR=0
CLI_LOCAL_LOG_DIR=0

COLOR_CYAN='\033[0;36m'
COLOR_GREEN='\033[0;32m'
COLOR_YELLOW='\033[1;33m'
COLOR_RED='\033[0;31m'
COLOR_RESET='\033[0m'

write_step() {
    printf '%b==> %s%b\n' "$COLOR_CYAN" "$1" "$COLOR_RESET"
}

write_pass() {
    printf '    %b[OK] %s%b\n' "$COLOR_GREEN" "$1" "$COLOR_RESET"
}

write_warn() {
    printf '    %b[WARN] %s%b\n' "$COLOR_YELLOW" "$1" "$COLOR_RESET"
}

fail_deploy() {
    local code="${2:-1}"
    printf '    %b[FEHLER] %s%b\n' "$COLOR_RED" "$1" "$COLOR_RESET" >&2
    exit "$code"
}

show_help() {
    cat <<'EOF'
Verwendung: ./scripts/deploy-update.sh [--host <HOST> --user <USER> --remote-dir <PFAD>] [OPTIONEN]

Konfigurationsdatei (optional, Standard: ./.deploy.env falls vorhanden):
  --config <PFAD>             Pfad zu einer KEY=VALUE-Deploy-Konfiguration (siehe .deploy.env.example).
                              CLI-Parameter überschreiben stets Werte aus der Konfigurationsdatei.
                              Passwörter/Secrets sind in der Konfigurationsdatei verboten (ASVS V13.3.1).

Pflichtparameter (per CLI oder .deploy.env):
  --host <HOST>               SFTP-Hostname (z. B. sftp.world4you.com)
  --user <USER>               SFTP-Benutzername
  --remote-dir <PFAD>         Zielverzeichnis der Installation am Server
                              (bei Updates: enthält config/bootstrap.php; bei --initial: leer/neu)

Authentifizierung (ASVS-konform – bewusst KEIN Klartext-Passwort-Parameter):
  -i, --identity-file <KEY>   Pfad zum SSH-Private-Key (empfohlen, z. B. ~/.ssh/id_ed25519)
  --port <PORT>               SFTP-Port (Standard: 22)
                              Ohne -i nutzt OpenSSH den SSH-Agent oder fragt das Passwort
                              interaktiv über /dev/tty ab.

Release-Quelle & Build-Optionen:
  --release-dir <DIR>         Bereits gebautes Release-Verzeichnis verwenden (überspringt Build)
  -v, --version <VER>         Explizite Version für den Build (Standard: lokaler Git-Tag)
  --with-checks               Führt vor dem Build `composer check` (PHPStan + PHPUnit) aus
  --skip-audit                Überspringt `composer audit --no-dev` beim Build

Steuerung & Sicherheit:
  --initial                   Erst-Deployment in ein frisches/leeres Zielverzeichnis (bricht ab,
                              falls config/bootstrap.php, var/.deployed-release.json oder
                              public/index.php bereits existiert; config/bootstrap.php bleibt manuell)
  --ui-host <HOST>            (Nur mit --initial & --ping-host) Erzeugt 2-Subdomain public/.htaccess
  --ping-host <HOST>          Ping-/Cron-Subdomain (für --initial .htaccess, --db-* und automatische
                              Migrationen nach Update mit --allow-migrations)
  --dry-run                   Zeigt den kompletten SFTP-Plan ohne Server-Zugriff
  --full                      Erzwingt vollständigen Verzeichnis-Swap statt Datei-Delta-Update
  --allow-migrations          Erlaubt Update trotz neuer/geänderter `migrations/*.php`
                              (mit --ping-host werden Migrationen nach dem Swap direkt ausgeführt)
  --rollback <PREV-NAME>      Stellt `var/deploy-backups/<PREV-NAME>` per SFTP-rename wieder her
                              (erkennt Delta- & Full-Swap-Backups automatisch)
  --health-url <URL>          Prüft nach dem Swap per HTTPS (curl), ob die UI HTTP 200 liefert
  --simulate-remote-json <F>  Nur für lokale --dry-run-Tests: lokale JSON-Datei als simuliertes
                              `var/.deployed-release.json` gegen das neue Release prüfen
  --simulate-rollback-manifest <F>
                              Nur für lokale --rollback --dry-run-Tests: lokale JSON-Datei als
                              simuliertes `rollback-manifest.json` verwenden

Datenbank-Wartung per SFTP-Einmal-Token + HTTPS (E-006, benötigt --ping-host):
  --db-status                 Zeigt Migrations-, Tabellen- und Setup-Status der Live-Datenbank
  --db-migrate                Führt alle ausstehenden Doctrine-Migrationen auf der Live-DB aus
  --db-reset                  Setzt eine UNVOLLSTÄNDIGE Erst-Setup-DB (ohne setup.completed_at) zurück
  --force-reset-db            Vollständiger DB-Reset auch bei abgeschlossener Instanz (erfordert
                              interaktive Bestätigung 'RESET' oder --yes-force-reset-db)
  --yes-force-reset-db        Bestätigt --force-reset-db ohne interaktive Rückfrage

Log-Download per SFTP (E-014, eigenständiger Modus ohne Build/Deploy):
  --download-logs             Lädt Logs vom Webserver per SFTP herunter (ohne Remote-Dateien zu löschen)
  --logs-scope <SCOPE>        Auswahl: all (Standard), app (<RemoteDir>/var/log) oder server
  --server-log-dir <PFAD>     Optionales Webserver-/PHP-Log-Verzeichnis am Server (oder DEPLOY_SERVER_LOG_DIR)
  --logs-dir <PFAD>           Lokales Zielverzeichnis (Standard: var/log/remote, bereits in .gitignore)

Webspace-Wipe / Werkszustand (E-015, eigenständiger Modus – unwiderruflich!):
  --wipe-remote               Löscht ALLE Dateien & Unterordner inkl. Dotfiles innerhalb von <RemoteDir>
                              (config/bootstrap.php, public/.htaccess, .htpasswd, Logs, Backups);
                              <RemoteDir> selbst bleibt als leerer Ordner bestehen.
                              Zweistufiger Schutz: Marker-Prüfung + interaktive Quittierung 'WIPE'.
  --with-db-reset             (Nur mit --wipe-remote, benötigt --ping-host) Führt vor dem Datei-Wipe
                              automatisch den DB-Vollreset (--force-reset-db) aus
  --yes-wipe-remote           Überspringt die interaktive 'WIPE'-Abfrage (für automatisierte Skripte)
  -h, --help                  Zeigt diese Hilfe an
EOF
}

load_deploy_config() {
    local cfg_path="$1"
    local line_no=0
    local raw_line=""
    local trimmed=""
    local key=""
    local val=""

    while IFS= read -r raw_line || [[ -n "$raw_line" ]]; do
        line_no=$((line_no + 1))
        raw_line="${raw_line%$'\r'}"
        trimmed="${raw_line#"${raw_line%%[![:space:]]*}"}"
        trimmed="${trimmed%"${trimmed##*[![:space:]]}"}"

        if [[ -z "$trimmed" || "$trimmed" == \#* ]]; then
            continue
        fi
        if [[ "$trimmed" != *"="* ]]; then
            fail_deploy "Ungültige Zeile ${line_no} in ${cfg_path} (erwartet KEY=VALUE)."
        fi

        key="${trimmed%%=*}"
        val="${trimmed#*=}"
        key="${key#"${key%%[![:space:]]*}"}"
        key="${key%"${key##*[![:space:]]}"}"
        val="${val#"${val%%[![:space:]]*}"}"
        val="${val%"${val##*[![:space:]]}"}"

        if [[ ${#val} -ge 2 ]]; then
            if [[ ( "${val:0:1}" == '"' && "${val: -1}" == '"' ) || ( "${val:0:1}" == "'" && "${val: -1}" == "'" ) ]]; then
                val="${val:1:${#val}-2}"
            fi
        fi

        if [[ "$val" =~ [[:cntrl:]] ]]; then
            fail_deploy "Ungültige Steuerzeichen in ${cfg_path} (Zeile ${line_no}, Schlüssel '${key}')."
        fi

        local key_upper="${key^^}"
        if [[ "$key_upper" == *PASSWORD* || "$key_upper" == *PASSWD* || "$key_upper" == *SECRET* || "$key_upper" == *TOKEN* || "$key_upper" == *PASS ]]; then
            fail_deploy "SICHERHEITSSTOPP (ASVS V13.3.1): Schlüssel '${key}' in ${cfg_path} (Zeile ${line_no}) ist verboten. Keine Passwörter/Secrets in .deploy.env speichern!"
        fi

        case "$key" in
            DEPLOY_HOST)
                [[ "$CLI_HOST" -eq 0 ]] && SFTP_HOST="$val"
                ;;
            DEPLOY_USER)
                [[ "$CLI_USER" -eq 0 ]] && SFTP_USER="$val"
                ;;
            DEPLOY_PORT)
                [[ "$CLI_PORT" -eq 0 && -n "$val" ]] && SFTP_PORT="$val"
                ;;
            DEPLOY_REMOTE_DIR)
                [[ "$CLI_REMOTE_DIR" -eq 0 ]] && REMOTE_DIR="$val"
                ;;
            DEPLOY_IDENTITY_FILE)
                [[ "$CLI_IDENTITY_FILE" -eq 0 ]] && IDENTITY_FILE="$val"
                ;;
            DEPLOY_UI_HOST)
                [[ "$CLI_UI_HOST" -eq 0 ]] && UI_HOST="$val"
                ;;
            DEPLOY_PING_HOST)
                [[ "$CLI_PING_HOST" -eq 0 ]] && PING_HOST="$val"
                ;;
            DEPLOY_HEALTH_URL)
                [[ "$CLI_HEALTH_URL" -eq 0 ]] && HEALTH_URL="$val"
                ;;
            DEPLOY_SERVER_LOG_DIR)
                [[ "$CLI_SERVER_LOG_DIR" -eq 0 ]] && SERVER_LOG_DIR="$val"
                ;;
            DEPLOY_LOCAL_LOG_DIR)
                [[ "$CLI_LOCAL_LOG_DIR" -eq 0 ]] && LOCAL_LOG_DIR="$val"
                ;;
            *)
                fail_deploy "Unbekannter Schlüssel '${key}' in ${cfg_path} (Zeile ${line_no}). Erlaubt: DEPLOY_HOST, DEPLOY_USER, DEPLOY_PORT, DEPLOY_REMOTE_DIR, DEPLOY_IDENTITY_FILE, DEPLOY_UI_HOST, DEPLOY_PING_HOST, DEPLOY_HEALTH_URL, DEPLOY_SERVER_LOG_DIR, DEPLOY_LOCAL_LOG_DIR."
                ;;
        esac
    done < "$cfg_path"
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --config)
            [[ $# -ge 2 ]] || fail_deploy "Option $1 erwartet einen Dateipfad."
            CONFIG_FILE="$2"
            CONFIG_EXPLICIT=1
            shift 2
            ;;
        --host)
            [[ $# -ge 2 ]] || fail_deploy "Option $1 erwartet einen Hostnamen."
            SFTP_HOST="$2"
            CLI_HOST=1
            shift 2
            ;;
        --user)
            [[ $# -ge 2 ]] || fail_deploy "Option $1 erwartet einen Benutzernamen."
            SFTP_USER="$2"
            CLI_USER=1
            shift 2
            ;;
        --port)
            [[ $# -ge 2 ]] || fail_deploy "Option $1 erwartet eine Portnummer."
            SFTP_PORT="$2"
            CLI_PORT=1
            shift 2
            ;;
        --remote-dir)
            [[ $# -ge 2 ]] || fail_deploy "Option $1 erwartet einen Remote-Pfad."
            REMOTE_DIR="$2"
            CLI_REMOTE_DIR=1
            shift 2
            ;;
        -i|--identity-file)
            [[ $# -ge 2 ]] || fail_deploy "Option $1 erwartet einen Key-Pfad."
            IDENTITY_FILE="$2"
            CLI_IDENTITY_FILE=1
            shift 2
            ;;
        --release-dir)
            [[ $# -ge 2 ]] || fail_deploy "Option $1 erwartet ein Verzeichnis."
            RELEASE_DIR="$2"
            shift 2
            ;;
        -v|--version)
            [[ $# -ge 2 ]] || fail_deploy "Option $1 erwartet eine Version."
            VERSION="$2"
            shift 2
            ;;
        --with-checks)
            WITH_CHECKS=1
            shift
            ;;
        --skip-audit)
            SKIP_AUDIT=1
            shift
            ;;
        --allow-migrations)
            ALLOW_MIGRATIONS=1
            shift
            ;;
        --dry-run)
            DRY_RUN=1
            shift
            ;;
        --full)
            FORCE_FULL=1
            shift
            ;;
        --initial)
            INITIAL_DEPLOY=1
            shift
            ;;
        --ui-host)
            [[ $# -ge 2 ]] || fail_deploy "Option $1 erwartet einen Hostnamen."
            UI_HOST="$2"
            CLI_UI_HOST=1
            shift 2
            ;;
        --ping-host)
            [[ $# -ge 2 ]] || fail_deploy "Option $1 erwartet einen Hostnamen."
            PING_HOST="$2"
            CLI_PING_HOST=1
            shift 2
            ;;
        --rollback)
            [[ $# -ge 2 ]] || fail_deploy "Option $1 erwartet den Namen eines Backup-Ordners (z. B. prev-20261210-203000-v0.2)."
            ROLLBACK_NAME="$2"
            shift 2
            ;;
        --health-url)
            [[ $# -ge 2 ]] || fail_deploy "Option $1 erwartet eine HTTPS-URL."
            HEALTH_URL="$2"
            CLI_HEALTH_URL=1
            shift 2
            ;;
        --simulate-remote-json)
            [[ $# -ge 2 ]] || fail_deploy "Option $1 erwartet eine Datei."
            SIMULATE_DEPLOYED_JSON="$2"
            shift 2
            ;;
        --simulate-rollback-manifest)
            [[ $# -ge 2 ]] || fail_deploy "Option $1 erwartet eine Datei."
            SIMULATE_ROLLBACK_MANIFEST="$2"
            shift 2
            ;;
        --db-status)
            [[ -z "$DB_ACTION" ]] || fail_deploy "Nur eine --db-*-Aktion gleichzeitig zulässig."
            DB_ACTION="status"
            shift
            ;;
        --db-migrate)
            [[ -z "$DB_ACTION" ]] || fail_deploy "Nur eine --db-*-Aktion gleichzeitig zulässig."
            DB_ACTION="migrate"
            shift
            ;;
        --db-reset)
            [[ -z "$DB_ACTION" ]] || fail_deploy "Nur eine --db-*-Aktion gleichzeitig zulässig."
            DB_ACTION="reset"
            shift
            ;;
        --force-reset-db)
            [[ -z "$DB_ACTION" || "$DB_ACTION" == "reset" ]] || fail_deploy "Nur eine --db-*-Aktion gleichzeitig zulässig."
            DB_ACTION="reset"
            FORCE_RESET_DB=1
            shift
            ;;
        --yes-force-reset-db)
            YES_FORCE_RESET_DB=1
            shift
            ;;
        --download-logs)
            DOWNLOAD_LOGS=1
            shift
            ;;
        --logs-scope)
            [[ $# -ge 2 ]] || fail_deploy "Option $1 erwartet all, app oder server."
            LOGS_SCOPE="$2"
            shift 2
            ;;
        --server-log-dir)
            [[ $# -ge 2 ]] || fail_deploy "Option $1 erwartet einen Remote-Log-Pfad."
            SERVER_LOG_DIR="$2"
            CLI_SERVER_LOG_DIR=1
            shift 2
            ;;
        --logs-dir)
            [[ $# -ge 2 ]] || fail_deploy "Option $1 erwartet ein lokales Zielverzeichnis."
            LOCAL_LOG_DIR="$2"
            CLI_LOCAL_LOG_DIR=1
            shift 2
            ;;
        --wipe-remote)
            WIPE_REMOTE=1
            shift
            ;;
        --with-db-reset)
            WITH_DB_RESET=1
            shift
            ;;
        --yes-wipe-remote)
            YES_WIPE_REMOTE=1
            shift
            ;;
        -h|--help)
            show_help
            exit 0
            ;;
        *)
            fail_deploy "Unbekannte Option: $1 (Hilfe mit --help)"
            ;;
    esac
done

# ------------------------------------------------------------------------------
# Konfigurationsdatei laden (.deploy.env / --config, CLI überschreibt Config)
# ------------------------------------------------------------------------------
if [[ "$CONFIG_EXPLICIT" -eq 1 ]]; then
    [[ -f "$CONFIG_FILE" ]] || fail_deploy "Konfigurationsdatei nicht gefunden: ${CONFIG_FILE}"
    load_deploy_config "$CONFIG_FILE"
    write_pass "Konfiguration geladen: ${CONFIG_FILE}"
elif [[ -f "${REPO_ROOT}/.deploy.env" ]]; then
    CONFIG_FILE="${REPO_ROOT}/.deploy.env"
    load_deploy_config "$CONFIG_FILE"
    write_pass "Konfiguration geladen: ${CONFIG_FILE}"
fi

if [[ -n "$IDENTITY_FILE" && "$IDENTITY_FILE" == "~/"* ]]; then
    IDENTITY_FILE="${HOME}/${IDENTITY_FILE:2}"
fi

# ------------------------------------------------------------------------------
# Parameter-Validierung (strikt gegen Pfad-/Argument-Injektion)
# ------------------------------------------------------------------------------
[[ -n "$SFTP_HOST" ]] || fail_deploy "Pflichtparameter --host fehlt (per CLI oder DEPLOY_HOST in .deploy.env angeben)."
[[ -n "$SFTP_USER" ]] || fail_deploy "Pflichtparameter --user fehlt (per CLI oder DEPLOY_USER in .deploy.env angeben)."
[[ -n "$REMOTE_DIR" ]] || fail_deploy "Pflichtparameter --remote-dir fehlt (per CLI oder DEPLOY_REMOTE_DIR in .deploy.env angeben)."

if [[ ! "$SFTP_HOST" =~ ^[A-Za-z0-9._-]+$ ]]; then
    fail_deploy "Ungültiger Hostname: ${SFTP_HOST}"
fi
if [[ ! "$SFTP_USER" =~ ^[A-Za-z0-9._@-]+$ ]]; then
    fail_deploy "Ungültiger Benutzername: ${SFTP_USER}"
fi
if [[ ! "$SFTP_PORT" =~ ^[0-9]{1,5}$ ]] || (( SFTP_PORT < 1 || SFTP_PORT > 65535 )); then
    fail_deploy "Ungültiger Port: ${SFTP_PORT}"
fi

# Trailing-Slashes am Remote-Dir entfernen, Root '/' verbieten
REMOTE_DIR="${REMOTE_DIR%/}"
if [[ -z "$REMOTE_DIR" || "$REMOTE_DIR" == "/" || "$REMOTE_DIR" == *".."* || "$REMOTE_DIR" =~ [[:space:]\"\'\\] ]]; then
    fail_deploy "Ungültiger oder unsicherer --remote-dir Pfad: '${REMOTE_DIR}'"
fi

if [[ -n "$IDENTITY_FILE" && ! -f "$IDENTITY_FILE" ]]; then
    fail_deploy "SSH-Key-Datei nicht gefunden: ${IDENTITY_FILE}"
fi

if [[ -n "$ROLLBACK_NAME" && ! "$ROLLBACK_NAME" =~ ^[A-Za-z0-9._-]{1,120}$ ]]; then
    fail_deploy "Ungültiger Rollback-Ordnername: '${ROLLBACK_NAME}'"
fi

if [[ -n "$HEALTH_URL" && ! "$HEALTH_URL" =~ ^https:// ]]; then
    fail_deploy "--health-url muss mit https:// beginnen."
fi

if [[ "$INITIAL_DEPLOY" -eq 1 && -n "$ROLLBACK_NAME" ]]; then
    fail_deploy "--initial und --rollback können nicht kombiniert werden."
fi
if [[ -n "$DB_ACTION" && ( "$INITIAL_DEPLOY" -eq 1 || -n "$ROLLBACK_NAME" ) ]]; then
    fail_deploy "--db-* / --force-reset-db kann nicht mit --initial oder --rollback kombiniert werden."
fi
if [[ "$DOWNLOAD_LOGS" -eq 1 && ( "$INITIAL_DEPLOY" -eq 1 || -n "$ROLLBACK_NAME" || -n "$DB_ACTION" ) ]]; then
    fail_deploy "--download-logs kann nicht mit --initial, --rollback oder --db-* kombiniert werden."
fi
if [[ "$WIPE_REMOTE" -eq 1 && ( "$INITIAL_DEPLOY" -eq 1 || -n "$ROLLBACK_NAME" || -n "$DB_ACTION" || "$DOWNLOAD_LOGS" -eq 1 ) ]]; then
    fail_deploy "--wipe-remote kann nicht mit --initial, --rollback, --db-* oder --download-logs kombiniert werden."
fi
if [[ "$WITH_DB_RESET" -eq 1 && "$WIPE_REMOTE" -ne 1 ]]; then
    fail_deploy "--with-db-reset ist nur zusammen mit --wipe-remote erlaubt."
fi
if [[ "$WITH_DB_RESET" -eq 1 && -z "$PING_HOST" ]]; then
    fail_deploy "Für --wipe-remote --with-db-reset muss --ping-host oder DEPLOY_PING_HOST angegeben werden."
fi

case "$LOGS_SCOPE" in
    all|app|server) ;;
    *) fail_deploy "Ungültiger --logs-scope '${LOGS_SCOPE}' (erlaubt: all, app, server)." ;;
esac

if [[ -n "$SERVER_LOG_DIR" ]]; then
    SERVER_LOG_DIR="${SERVER_LOG_DIR%/}"
    if [[ -z "$SERVER_LOG_DIR" || "$SERVER_LOG_DIR" == "/" || "$SERVER_LOG_DIR" == *".."* || "$SERVER_LOG_DIR" =~ [[:space:]\"\'\\\;] ]]; then
        fail_deploy "Ungültiger oder unsicherer --server-log-dir Pfad: '${SERVER_LOG_DIR}'"
    fi
fi

if [[ "$DOWNLOAD_LOGS" -eq 1 && "$LOGS_SCOPE" == "server" && -z "$SERVER_LOG_DIR" ]]; then
    fail_deploy "Für --logs-scope server muss --server-log-dir oder DEPLOY_SERVER_LOG_DIR angegeben werden."
fi

if [[ -z "$LOCAL_LOG_DIR" ]]; then
    LOCAL_LOG_DIR="${REPO_ROOT}/var/log/remote"
elif [[ "$LOCAL_LOG_DIR" != /* ]]; then
    LOCAL_LOG_DIR="${REPO_ROOT}/${LOCAL_LOG_DIR}"
fi
LOCAL_LOG_DIR="${LOCAL_LOG_DIR%/}"
if [[ -z "$LOCAL_LOG_DIR" || "$LOCAL_LOG_DIR" == "/" || "$LOCAL_LOG_DIR" == *".."* || "$LOCAL_LOG_DIR" =~ [\"\'\\\;] || "$LOCAL_LOG_DIR" =~ [[:cntrl:]] ]]; then
    fail_deploy "Ungültiger oder unsicherer --logs-dir Pfad: '${LOCAL_LOG_DIR}'"
fi

DNS_REGEX='^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$'

if [[ -n "$UI_HOST" ]]; then
    if [[ ! "$UI_HOST" =~ $DNS_REGEX ]]; then
        fail_deploy "Ungültiger --ui-host Hostname: '${UI_HOST}'"
    fi
    if [[ "$INITIAL_DEPLOY" -ne 1 ]]; then
        if [[ "$CLI_UI_HOST" -eq 1 ]]; then
            fail_deploy "--ui-host ist nur zusammen mit --initial und --ping-host erlaubt."
        fi
        # Aus .deploy.env geladen: nur bei --initial relevant, sonst ignorieren
        UI_HOST=""
    elif [[ -z "$PING_HOST" ]]; then
        fail_deploy "--ui-host und --ping-host müssen gemeinsam angegeben werden."
    fi
fi

if [[ -n "$PING_HOST" ]]; then
    if [[ ! "$PING_HOST" =~ $DNS_REGEX ]]; then
        fail_deploy "Ungültiger --ping-host Hostname: '${PING_HOST}'"
    fi
    if [[ "$INITIAL_DEPLOY" -eq 1 && -z "$UI_HOST" ]]; then
        fail_deploy "Bei --initial müssen --ui-host und --ping-host gemeinsam angegeben werden."
    fi
    if [[ -n "$UI_HOST" && "${UI_HOST,,}" == "${PING_HOST,,}" ]]; then
        fail_deploy "--ui-host und --ping-host müssen unterschiedliche Subdomains sein (ADR-03 / ASVS V3.5.4)."
    fi
fi

if [[ -n "$DB_ACTION" && -z "$PING_HOST" ]]; then
    fail_deploy "Für --db-${DB_ACTION} / --force-reset-db muss --ping-host <ping-subdomain> angegeben werden."
fi

if ! command -v sftp >/dev/null 2>&1; then
    fail_deploy "Benötigtes Werkzeug fehlt in PATH: sftp"
fi
if [[ "$DOWNLOAD_LOGS" -ne 1 ]] && ! command -v php >/dev/null 2>&1; then
    fail_deploy "Benötigtes Werkzeug fehlt in PATH: php"
fi

# Temporäres Arbeitsverzeichnis (wird bei Beendigung zuverlässig gelöscht)
TMP_WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/hm-deploy-XXXXXX")"
SSH_CTL_PATH="${TMP_WORK_DIR}/sftp-ctl.sock"

cleanup() {
    if [[ -S "$SSH_CTL_PATH" ]] && command -v ssh >/dev/null 2>&1; then
        ssh -S "$SSH_CTL_PATH" -O exit "${SFTP_USER}@${SFTP_HOST}" >/dev/null 2>&1 || true
    fi
    if [[ -n "${TMP_WORK_DIR:-}" && -d "$TMP_WORK_DIR" ]]; then
        rm -rf "$TMP_WORK_DIR"
    fi
}
trap cleanup EXIT

SFTP_COMMON_OPTS=(
    -P "$SFTP_PORT"
    -o "StrictHostKeyChecking=accept-new"
    -o "ConnectTimeout=15"
    -o "ControlMaster=auto"
    -o "ControlPath=${SSH_CTL_PATH}"
    -o "ControlPersist=300"
)
if [[ -n "$IDENTITY_FILE" ]]; then
    SFTP_COMMON_OPTS+=(-i "$IDENTITY_FILE")
fi

run_sftp_batch() {
    local batch_file="$1"
    if [[ -n "$IDENTITY_FILE" ]]; then
        sftp "${SFTP_COMMON_OPTS[@]}" -b "$batch_file" "${SFTP_USER}@${SFTP_HOST}"
    else
        # Ohne -b erlaubt OpenSSH interaktive Passwortabfrage über /dev/tty
        # und hält die Sitzung über ControlPersist für Folge-Batches offen.
        sftp "${SFTP_COMMON_OPTS[@]}" "${SFTP_USER}@${SFTP_HOST}" < "$batch_file"
    fi
}

TIMESTAMP_UTC="$(date -u '+%Y%m%d-%H%M%S')"

run_remote_db_task() {
    local action="$1"
    local force_reset="$2"
    local endpoint_url="https://${PING_HOST}/cron/deploy-db"
    local task_json_file="${TMP_WORK_DIR}/deploy-task.json"
    local upload_task_batch="${TMP_WORK_DIR}/upload-db-task.sftp"
    local cleanup_task_batch="${TMP_WORK_DIR}/cleanup-db-task.sftp"
    local response_file="${TMP_WORK_DIR}/db-task-response.txt"

    if [[ "$action" == "reset" && "$force_reset" -eq 1 && "$DRY_RUN" -eq 0 && "$YES_FORCE_RESET_DB" -ne 1 ]]; then
        write_warn "ACHTUNG: --force-reset-db löscht ALLE Tabellen inkl. Benutzer, Geräte, Pings & Einstellungen unwiderruflich!"
        local confirm_input=""
        read -r -p "Zum Fortfahren exakt 'RESET' eingeben: " confirm_input
        if [[ "$confirm_input" != "RESET" ]]; then
            fail_deploy "Force-Reset abgebrochen (Bestätigung nicht erteilt)."
        fi
    fi

    local raw_token
    raw_token="$(php -r 'echo bin2hex(random_bytes(32));')"
    [[ "$raw_token" =~ ^[0-9a-f]{64}$ ]] || fail_deploy "Konnte Einmal-Token nicht generieren."

    printf '%s' "$raw_token" | php -r '
declare(strict_types=1);
$action     = $argv[1];
$forceReset = ($argv[2] === "1");
$outFile    = $argv[3];
$rawToken   = trim((string) stream_get_contents(STDIN));

$expiresAt = (new DateTimeImmutable("now", new DateTimeZone("UTC")))
    ->modify("+300 seconds")
    ->format("Y-m-d\\TH:i:s\\Z");

$payload = [
    "action"         => $action,
    "force_reset"    => $forceReset,
    "token_hash"     => hash("sha256", $rawToken),
    "expires_at_utc" => $expiresAt,
];

file_put_contents($outFile, json_encode($payload, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR) . "\n");
chmod($outFile, 0600);
' "$action" "$force_reset" "$task_json_file"

    cat > "$upload_task_batch" <<EOF
cd ${REMOTE_DIR}
put "${task_json_file}" var/.deploy-task.json
-chmod 600 var/.deploy-task.json
EOF

    cat > "$cleanup_task_batch" <<EOF
cd ${REMOTE_DIR}
-rm var/.deploy-task.json
EOF

    if [[ "$DRY_RUN" -eq 1 ]]; then
        write_warn "DRY-RUN aktiv – es wird KEINE Task-Datei hochgeladen und KEINE DB verändert."
        printf '\n=== DRY-RUN Datenbank-Wartung ===\n'
        printf '  Aktion          : %s (force_reset=%s)\n' "$action" "$force_reset"
        printf '  Ziel-Endpunkt   : POST %s\n' "$endpoint_url"
        printf '  Autorisierung   : SFTP var/.deploy-task.json (SHA-256-Hash, 5 Min TTL, Einmal-Verbrauch)\n'
        printf '\n--- Geplanter SFTP-Task-Upload ---\n'
        cat "$upload_task_batch"
        printf '\n--- Geplantes var/.deploy-task.json (ohne Klartext-Token) ---\n'
        cat "$task_json_file"
        return 0
    fi

    command -v curl >/dev/null 2>&1 || fail_deploy "Benötigtes Werkzeug fehlt in PATH: curl"

    write_step "Autorisiere DB-Aktion '${action}' per SFTP-Einmal-Token (var/.deploy-task.json)..."
    run_sftp_batch "$upload_task_batch" || fail_deploy "Upload von var/.deploy-task.json fehlgeschlagen."

    write_step "Führe DB-Aktion '${action}' über HTTPS aus: POST ${endpoint_url}"
    local http_code="000"
    if curl --http1.1 -sS -X POST -d "" \
        --proto '=https' --tlsv1.2 \
        -K - \
        -H "Accept: application/json" \
        --max-time 60 \
        -o "$response_file" \
        -w '%{http_code}' \
        "$endpoint_url" > "${TMP_WORK_DIR}/http_code.txt" <<EOF
header = "Authorization: Bearer ${raw_token}"
EOF
    then
        http_code="$(cat "${TMP_WORK_DIR}/http_code.txt")"
    else
        http_code="000"
    fi

    if [[ "$http_code" != "200" ]]; then
        # Sicherheitshalber remote Task-Datei entfernen, falls Request gar nicht ankam
        run_sftp_batch "$cleanup_task_batch" >/dev/null 2>&1 || true
        local err_msg=""
        if [[ -f "$response_file" ]]; then
            err_msg="$(php -r '$d = json_decode((string) file_get_contents($argv[1]), true); echo is_array($d) && is_string($d["error"] ?? null) ? $d["error"] : trim((string) file_get_contents($argv[1]));' "$response_file" 2>/dev/null || true)"
        fi
        fail_deploy "DB-Aktion '${action}' fehlgeschlagen (HTTP ${http_code})${err_msg:+: ${err_msg}}"
    fi

    write_pass "DB-Aktion '${action}' erfolgreich ausgeführt (HTTP 200)."
    php -r '
declare(strict_types=1);
$data = json_decode((string) file_get_contents($argv[1]), true);
if (!is_array($data)) {
    exit(0);
}
echo json_encode($data, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) . "\n";
' "$response_file"
}

# ==============================================================================
# MODUS C: STANDALONE DATENBANK-WARTUNG (SFTP-EINMAL-TOKEN + HTTPS, E-006)
# ==============================================================================
if [[ -n "$DB_ACTION" ]]; then
    run_remote_db_task "$DB_ACTION" "$FORCE_RESET_DB"
    exit 0
fi

# ==============================================================================
# MODUS D: SFTP-LOG-DOWNLOAD (--download-logs, E-014)
# ==============================================================================
run_download_logs() {
    local app_remote="${REMOTE_DIR}/var/log"
    local app_local="${LOCAL_LOG_DIR}/app"
    local server_local="${LOCAL_LOG_DIR}/server"
    local batch_file="${TMP_WORK_DIR}/download-logs.sftp"
    local fetch_app=0
    local fetch_server=0

    if [[ "$LOGS_SCOPE" == "all" || "$LOGS_SCOPE" == "app" ]]; then
        fetch_app=1
    fi
    if [[ "$LOGS_SCOPE" == "all" || "$LOGS_SCOPE" == "server" ]]; then
        if [[ -n "$SERVER_LOG_DIR" ]]; then
            fetch_server=1
        elif [[ "$LOGS_SCOPE" == "all" ]]; then
            write_warn "Kein Server-Log-Verzeichnis konfiguriert (DEPLOY_SERVER_LOG_DIR / --server-log-dir) – lade nur App-Logs."
        fi
    fi

    : > "$batch_file"
    if [[ "$fetch_app" -eq 1 ]]; then
        [[ "$DRY_RUN" -eq 0 ]] && mkdir -p "$app_local"
        {
            printf 'lcd "%s"\n' "$app_local"
            printf 'cd %s\n' "$app_remote"
            printf '%s\n' '-get -p *'
        } >> "$batch_file"
    fi
    if [[ "$fetch_server" -eq 1 ]]; then
        [[ "$DRY_RUN" -eq 0 ]] && mkdir -p "$server_local"
        {
            printf 'lcd "%s"\n' "$server_local"
            printf 'cd %s\n' "$SERVER_LOG_DIR"
            printf '%s\n' '-get -p *'
        } >> "$batch_file"
    fi

    write_step "SFTP-Log-Download (${LOGS_SCOPE}): ${SFTP_USER}@${SFTP_HOST}:${SFTP_PORT}"
    if [[ "$fetch_app" -eq 1 ]]; then
        printf '    App-Logs    : %s -> %s\n' "$app_remote" "$app_local"
    fi
    if [[ "$fetch_server" -eq 1 ]]; then
        printf '    Server-Logs : %s -> %s\n' "$SERVER_LOG_DIR" "$server_local"
    fi

    if [[ "$DRY_RUN" -eq 1 ]]; then
        write_warn "DRY-RUN aktiv – kein Server-Zugriff. Generierter SFTP-Batch:"
        cat "$batch_file"
        return 0
    fi

    run_sftp_batch "$batch_file" || fail_deploy "SFTP-Log-Download fehlgeschlagen."

    if [[ "$fetch_app" -eq 1 ]]; then
        local app_count
        app_count="$(find "$app_local" -maxdepth 1 -type f | wc -l | tr -d ' ')"
        write_pass "App-Logs synchronisiert (${app_count} Datei(en) in ${app_local}):"
        if [[ "$app_count" -gt 0 ]]; then
            ls -lh --time-style=long-iso "$app_local" 2>/dev/null || ls -lh "$app_local"
        fi
    fi
    if [[ "$fetch_server" -eq 1 ]]; then
        local server_count
        server_count="$(find "$server_local" -maxdepth 1 -type f | wc -l | tr -d ' ')"
        write_pass "Server-Logs synchronisiert (${server_count} Datei(en) in ${server_local}):"
        if [[ "$server_count" -gt 0 ]]; then
            ls -lh --time-style=long-iso "$server_local" 2>/dev/null || ls -lh "$server_local"
        fi
    fi
}

if [[ "$DOWNLOAD_LOGS" -eq 1 ]]; then
    run_download_logs
    exit 0
fi

# ==============================================================================
# MODUS E: WEBSPACE-WIPE / WERKSZUSTAND (--wipe-remote, E-015)
# ==============================================================================
run_wipe_remote() {
    write_step "Webspace-Wipe / Werkszustand: ${SFTP_USER}@${SFTP_HOST}:${SFTP_PORT} (${REMOTE_DIR})"

    if [[ "$DRY_RUN" -eq 1 ]]; then
        write_warn "DRY-RUN aktiv – kein Server-Zugriff. Geplanter Ablauf:"
        printf '    1. Rekursives SFTP-Inventar (ls -la) von %s (max. Tiefe 20, inkl. Dotfiles, ohne Symlink-Verfolgung)\n' "$REMOTE_DIR"
        printf '    2. Installations-Marker-Prüfung (mind. eine Datei aus: config/bootstrap.php, public/index.php, composer.json, var/.deployed-release.json)\n'
        printf '    3. Warnung zur manuellen Sicherung von config/bootstrap.php, config/.htpasswd, public/.htaccess, var/log/* & var/deploy-backups/* + Quittierung '\''WIPE'\''\n'
        if [[ "$WITH_DB_RESET" -eq 1 ]]; then
            printf '    4. Vorab-DB-Vollreset (force-reset-db) via https://%s/cron/deploy-db (solange die App noch online ist)\n' "$PING_HOST"
            printf '    5. Bottom-Up SFTP-Löschung aller Dateien (-rm) und Unterordner (-rmdir); %s bleibt leer bestehen\n' "$REMOTE_DIR"
            printf '    6. Post-Wipe-Prüfung (ls -la auf %s)\n' "$REMOTE_DIR"
        else
            printf '    4. Bottom-Up SFTP-Löschung aller Dateien (-rm) und Unterordner (-rmdir); %s bleibt leer bestehen\n' "$REMOTE_DIR"
            printf '    5. Post-Wipe-Prüfung (ls -la auf %s)\n' "$REMOTE_DIR"
        fi
        return 0
    fi

    local files_list="${TMP_WORK_DIR}/wipe-files.txt"
    local dirs_list="${TMP_WORK_DIR}/wipe-dirs.txt"
    local queue_file="${TMP_WORK_DIR}/wipe-queue.txt"
    local next_queue="${TMP_WORK_DIR}/wipe-next-queue.txt"
    local ls_batch="${TMP_WORK_DIR}/wipe-ls.sftp"
    local ls_out="${TMP_WORK_DIR}/wipe-ls.out"
    local delete_batch="${TMP_WORK_DIR}/wipe-delete.sftp"

    : > "$files_list"
    : > "$dirs_list"
    printf '\n' > "$queue_file"

    write_step "Erstelle rekursives SFTP-Inventar von ${REMOTE_DIR} ..."
    local depth=0
    local max_depth=20
    while [[ -s "$queue_file" && "$depth" -lt "$max_depth" ]]; do
        depth=$((depth + 1))
        php -r '
declare(strict_types=1);
$remoteDir = $argv[1];
$queue = file($argv[2], FILE_IGNORE_NEW_LINES);
if ($queue === false) {
    fwrite(STDERR, "Konnte Queue nicht lesen.\n");
    exit(1);
}
$lines = ["cd " . $remoteDir];
foreach ($queue as $dir) {
    if ($dir === "") {
        $lines[] = "ls -la";
    } else {
        $lines[] = "ls -la \"" . $dir . "\"";
    }
}
file_put_contents($argv[3], implode("\n", $lines) . "\n");
' "$REMOTE_DIR" "$queue_file" "$ls_batch"

        run_sftp_batch "$ls_batch" > "$ls_out" || fail_deploy "SFTP-Inventar fehlgeschlagen (Tiefe ${depth}). Prüfe ob '${REMOTE_DIR}' existiert."

        php -r '
declare(strict_types=1);
$lsOut = file($argv[1], FILE_IGNORE_NEW_LINES);
if ($lsOut === false) {
    exit(1);
}
$files = [];
$dirs = [];
$currentDir = "";
$seenPrompt = false;
foreach ($lsOut as $line) {
    $line = rtrim($line, "\r");
    if (preg_match("/^sftp>\s+ls -la(?:\s+\"([^\"]+)\"|\s+(\S+))?\s*$/", $line, $m) === 1) {
        $currentDir = $m[1] !== "" ? $m[1] : ($m[2] ?? "");
        $seenPrompt = true;
        continue;
    }
    if (!$seenPrompt) {
        continue;
    }
    if (preg_match("/^([dlcbps-])([rwxstST-]{9})\S*\s+\d+\s+\S+\s+\S+\s+\d+\s+\S+\s+\S+\s+\S+\s+(.+)$/", $line, $m) !== 1) {
        continue;
    }
    $type = $m[1];
    $name = $m[3];
    if ($type === "l") {
        $arrowPos = strpos($name, " -> ");
        if ($arrowPos !== false) {
            $name = substr($name, 0, $arrowPos);
        }
    }
    if ($name === "." || $name === ".." || $name === "") {
        continue;
    }
    if (str_contains($name, "/") || str_contains($name, "\\") || str_contains($name, "\"") || str_contains($name, ";") || $name === ".." || preg_match("/[\x00-\x1F\x7F]/", $name) === 1) {
        fwrite(STDERR, "Unsicherer Remote-Dateiname erkannt: " . $name . "\n");
        exit(2);
    }
    $rel = $currentDir === "" ? $name : ($currentDir . "/" . $name);
    if ($type === "d") {
        $dirs[] = $rel;
    } else {
        $files[] = $rel;
    }
}
if ($files !== []) {
    file_put_contents($argv[2], implode("\n", $files) . "\n", FILE_APPEND);
}
if ($dirs !== []) {
    file_put_contents($argv[3], implode("\n", $dirs) . "\n", FILE_APPEND);
    file_put_contents($argv[4], implode("\n", $dirs) . "\n");
} else {
    file_put_contents($argv[4], "");
}
' "$ls_out" "$files_list" "$dirs_list" "$next_queue" || fail_deploy "Fehler beim Auswerten des SFTP-Inventars."

        mv "$next_queue" "$queue_file"
    done

    if [[ -s "$queue_file" ]]; then
        fail_deploy "SICHERHEITSSTOPP: Verzeichnistiefe > ${max_depth} in '${REMOTE_DIR}' überschritten. Abbruch."
    fi

    local file_count dir_count
    file_count="$(wc -l < "$files_list" | tr -d ' ')"
    dir_count="$(wc -l < "$dirs_list" | tr -d ' ')"

    if [[ "$file_count" -eq 0 && "$dir_count" -eq 0 ]]; then
        write_pass "Zielverzeichnis '${REMOTE_DIR}' ist bereits leer – nichts zu löschen."
        if [[ "$WITH_DB_RESET" -eq 1 ]]; then
            write_warn "--with-db-reset konnte nicht ausgeführt werden, da keine Anwendungsdateien mehr vorhanden sind."
        fi
        return 0
    fi

    # Stufe 1: Installations-Marker-Prüfung (verhindert Löschen eines fremden Ordners)
    local has_marker=0
    for marker in "config/bootstrap.php" "public/index.php" "composer.json" "var/.deployed-release.json"; do
        if grep -Fxq "$marker" "$files_list"; then
            has_marker=1
            break
        fi
    done
    if [[ "$has_marker" -ne 1 ]]; then
        fail_deploy "SICHERHEITSSTOPP: '${REMOTE_DIR}' enthält keine bekannte Heartbeat-Monitoring-Datei (config/bootstrap.php, public/index.php, composer.json oder var/.deployed-release.json). Wipe abgebrochen!"
    fi

    # Stufe 2: Warnung (inkl. Hinweis auf config/.htaccess) & Quittierung
    printf '\n'
    write_warn "============================================================================"
    write_warn "ACHTUNG: UNWIDERRUFLICHER WEBSPACE-WIPE (WERKSZUSTAND)"
    write_warn "============================================================================"
    printf '    Ziel-Server    : %s@%s:%s\n' "$SFTP_USER" "$SFTP_HOST" "$SFTP_PORT"
    printf '    Ziel-Ordner    : %s (bleibt danach als leerer Ordner bestehen)\n' "$REMOTE_DIR"
    printf '    Inventar       : %s Datei(en) und %s Unterordner werden gelöscht\n' "$file_count" "$dir_count"
    if [[ "$WITH_DB_RESET" -eq 1 ]]; then
        printf '    Datenbank      : VOLLSTÄNDIGER DB-RESET (--with-db-reset via https://%s/cron/deploy-db)\n' "$PING_HOST"
    else
        printf '    Datenbank      : unverändert (kein --with-db-reset angegeben)\n'
    fi
    write_warn "ACHTUNG: Auch instanz-spezifische Dateien werden UNWIDERRUFLICH mitgelöscht:"
    for critical in "config/bootstrap.php" "config/.htpasswd" "public/.htaccess" "var/.deployed-release.json"; do
        if grep -Fxq "$critical" "$files_list"; then
            printf '      - %s (VORHANDEN)\n' "$critical"
        fi
    done
    printf '      - var/log/* & var/deploy-backups/* (falls vorhanden)\n'
    write_warn "Bitte sichere config/bootstrap.php, public/.htaccess und Logs jetzt manuell, falls noch benötigt!"
    printf '\n'

    if [[ "$YES_WIPE_REMOTE" -ne 1 ]]; then
        local confirm_wipe=""
        read -r -p "Zum unwiderruflichen Löschen exakt 'WIPE' eingeben: " confirm_wipe
        if [[ "$confirm_wipe" != "WIPE" ]]; then
            fail_deploy "Webspace-Wipe abgebrochen (Quittierung nicht erteilt – nichts wurde verändert)."
        fi
    fi

    if [[ "$WITH_DB_RESET" -eq 1 ]]; then
        write_step "Führe vorab Datenbank-Vollreset aus (--with-db-reset) ..."
        local prev_yes_db="$YES_FORCE_RESET_DB"
        YES_FORCE_RESET_DB=1
        run_remote_db_task "reset" 1
        YES_FORCE_RESET_DB="$prev_yes_db"
    fi

    php -r '
declare(strict_types=1);
$remoteDir = $argv[1];
$files = file($argv[2], FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [];
$dirs = file($argv[3], FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [];
usort($dirs, static function (string $a, string $b): int {
    $da = substr_count($a, "/");
    $db = substr_count($b, "/");
    if ($da !== $db) {
        return $db <=> $da;
    }
    return strcmp($b, $a);
});
$lines = ["cd " . $remoteDir];
foreach ($files as $f) {
    $lines[] = "-rm \"" . $f . "\"";
}
foreach ($dirs as $d) {
    $lines[] = "-rmdir \"" . $d . "\"";
}
file_put_contents($argv[4], implode("\n", $lines) . "\n");
' "$REMOTE_DIR" "$files_list" "$dirs_list" "$delete_batch"

    write_step "Lösche ${file_count} Datei(en) und ${dir_count} Unterordner per SFTP ..."
    run_sftp_batch "$delete_batch" >/dev/null || fail_deploy "SFTP-Wipe fehlgeschlagen."

    # Post-Wipe-Prüfung
    local verify_batch="${TMP_WORK_DIR}/wipe-verify.sftp"
    local verify_out="${TMP_WORK_DIR}/wipe-verify.out"
    printf 'cd %s\nls -la\n' "$REMOTE_DIR" > "$verify_batch"
    run_sftp_batch "$verify_batch" > "$verify_out" || true

    local remaining
    remaining="$(php -r '
declare(strict_types=1);
$lines = file($argv[1], FILE_IGNORE_NEW_LINES) ?: [];
$count = 0;
$seen = false;
foreach ($lines as $line) {
    $line = rtrim($line, "\r");
    if (preg_match("/^sftp>\s+ls -la/", $line) === 1) { $seen = true; continue; }
    if (!$seen) { continue; }
    if (preg_match("/^([dlcbps-])([rwxstST-]{9})\S*\s+\d+\s+\S+\s+\S+\s+\d+\s+\S+\s+\S+\s+\S+\s+(.+)$/", $line, $m) === 1) {
        $name = $m[3];
        if ($name !== "." && $name !== "..") { $count++; }
    }
}
echo $count;
' "$verify_out")"

    if [[ "$remaining" -eq 0 ]]; then
        write_pass "Webspace-Wipe abgeschlossen: '${REMOTE_DIR}' ist jetzt komplett leer (Werkszustand)."
    else
        write_warn "Webspace-Wipe ausgeführt, aber ${remaining} Eintrag/Einträge verblieben in '${REMOTE_DIR}' (z. B. hoster-geschützte Dateien)."
    fi
}

if [[ "$WIPE_REMOTE" -eq 1 ]]; then
    run_wipe_remote
    exit 0
fi

# ==============================================================================
# MODUS A: ROLLBACK (--rollback <prev-name>, Delta- & Full-Swap-kompatibel)
# ==============================================================================
if [[ -n "$ROLLBACK_NAME" ]]; then
    BACKUP_REL="var/deploy-backups/${ROLLBACK_NAME}"
    ROLLED_BACK_REL="var/deploy-backups/rolled-back-${TIMESTAMP_UTC}"
    ROLLBACK_BATCH="${TMP_WORK_DIR}/rollback.sftp"
    LOCAL_RB_MANIFEST="${TMP_WORK_DIR}/rollback-manifest.json"
    LOCAL_PREV_DEPLOYED_JSON="${TMP_WORK_DIR}/previous-deployed-release.json"
    ROLLBACK_MODE="full"

    if [[ -n "$SIMULATE_ROLLBACK_MANIFEST" ]]; then
        [[ -f "$SIMULATE_ROLLBACK_MANIFEST" ]] || fail_deploy "Simuliertes Rollback-Manifest nicht gefunden: ${SIMULATE_ROLLBACK_MANIFEST}"
        cp "$SIMULATE_ROLLBACK_MANIFEST" "$LOCAL_RB_MANIFEST"
        if [[ -n "$SIMULATE_DEPLOYED_JSON" && -f "$SIMULATE_DEPLOYED_JSON" ]]; then
            cp "$SIMULATE_DEPLOYED_JSON" "$LOCAL_PREV_DEPLOYED_JSON"
        fi
    elif [[ "$DRY_RUN" -eq 0 ]]; then
        write_step "Prüfe Backup '${BACKUP_REL}' am Server (Delta- vs. Full-Swap-Rollback)"
        RB_PREFLIGHT_BATCH="${TMP_WORK_DIR}/rollback-preflight.sftp"
        cat > "$RB_PREFLIGHT_BATCH" <<EOF
cd ${REMOTE_DIR}
ls ${BACKUP_REL}
-get ${BACKUP_REL}/rollback-manifest.json ${LOCAL_RB_MANIFEST}
-get ${BACKUP_REL}/previous-deployed-release.json ${LOCAL_PREV_DEPLOYED_JSON}
EOF
        run_sftp_batch "$RB_PREFLIGHT_BATCH" || fail_deploy "Backup-Verzeichnis '${BACKUP_REL}' nicht gefunden oder SFTP-Login fehlgeschlagen."
    fi

    if [[ -f "$LOCAL_RB_MANIFEST" ]]; then
        ROLLBACK_MODE="$(php -r '
declare(strict_types=1);

$manifestFile = $argv[1];
$remoteDir    = $argv[2];
$backupRel    = $argv[3];
$rolledBack   = $argv[4];
$batchOut     = $argv[5];
$prevJsonFile = $argv[6];

$data = json_decode((string) file_get_contents($manifestFile), true);
if (!is_array($data)) {
    fwrite(STDERR, "Konnte rollback-manifest.json nicht parsen.\n");
    exit(1);
}

$mode = is_string($data["mode"] ?? null) ? $data["mode"] : "full";
if ($mode !== "delta") {
    echo "full";
    exit(0);
}

$allowedDirPrefixes = [
    "src/",
    "vendor/",
    "templates/",
    "resources/",
    "migrations/",
    "config/htaccess/",
    "public/assets/",
];
$allowedSingleFiles = [
    "public/index.php" => true,
    "bin/doctrine" => true,
    "composer.json" => true,
    "composer.lock" => true,
    "config/routes.php" => true,
    "config/bootstrap.example.php" => true,
    "docs/sbom.cdx.json" => true,
];

$isSafePath = static function (mixed $path) use ($allowedDirPrefixes, $allowedSingleFiles): bool {
    if (!is_string($path) || $path === "" || str_starts_with($path, "/") || str_contains($path, "..")) {
        return false;
    }
    if (preg_match("/[\\x00-\\x1F\\x7F\\s\"'\''\\\\]/", $path) === 1) {
        return false;
    }
    if (isset($allowedSingleFiles[$path])) {
        return true;
    }
    foreach ($allowedDirPrefixes as $prefix) {
        if (str_starts_with($path, $prefix) && strlen($path) > strlen($prefix)) {
            return true;
        }
    }
    return false;
};

$added    = is_array($data["added"] ?? null) ? $data["added"] : [];
$modified = is_array($data["modified"] ?? null) ? $data["modified"] : [];
$deleted  = is_array($data["deleted"] ?? null) ? $data["deleted"] : [];

foreach ([$added, $modified, $deleted] as $list) {
    foreach ($list as $p) {
        if (!$isSafePath($p)) {
            fwrite(STDERR, "Unsicherer Pfad im Rollback-Manifest abgelehnt: " . (is_string($p) ? $p : gettype($p)) . "\n");
            exit(1);
        }
    }
}

$collectDirs = static function (array $paths): array {
    $dirs = [];
    foreach ($paths as $p) {
        $dir = dirname((string) $p);
        while ($dir !== "." && $dir !== "" && $dir !== "/") {
            $dirs[$dir] = substr_count($dir, "/");
            $dir = dirname($dir);
        }
    }
    asort($dirs, SORT_NUMERIC);
    return array_keys($dirs);
};

$lines = [];
$lines[] = "cd " . $remoteDir;
$lines[] = "ls " . $backupRel;
$lines[] = "mkdir " . $rolledBack;

$liveToArchive = array_values(array_unique(array_merge($added, $modified)));
foreach ($collectDirs($liveToArchive) as $dir) {
    $lines[] = "-mkdir " . $rolledBack . "/" . $dir;
}
foreach ($liveToArchive as $rel) {
    $lines[] = "-rename " . $rel . " " . $rolledBack . "/" . $rel;
}

$restoreToLive = array_values(array_unique(array_merge($modified, $deleted)));
foreach ($collectDirs($restoreToLive) as $dir) {
    $lines[] = "-mkdir " . $dir;
}
foreach ($restoreToLive as $rel) {
    $lines[] = "rename " . $backupRel . "/" . $rel . " " . $rel;
}

$lines[] = "-rename var/cache/twig " . $rolledBack . "/cache-twig";
$lines[] = "-rename var/cache/doctrine " . $rolledBack . "/cache-doctrine";

if ($prevJsonFile !== "" && is_file($prevJsonFile)) {
    $lines[] = "put " . $prevJsonFile . " var/.deployed-release.json";
}

file_put_contents($batchOut, implode("\n", $lines) . "\n");
echo "delta";
' "$LOCAL_RB_MANIFEST" "$REMOTE_DIR" "$BACKUP_REL" "$ROLLED_BACK_REL" "$ROLLBACK_BATCH" "$LOCAL_PREV_DEPLOYED_JSON")" || fail_deploy "Delta-Rollback-Manifest ungültig oder unsicher."
    fi

    if [[ "$ROLLBACK_MODE" != "delta" ]]; then
        cat > "$ROLLBACK_BATCH" <<EOF
cd ${REMOTE_DIR}
ls ${BACKUP_REL}
mkdir ${ROLLED_BACK_REL}
mkdir ${ROLLED_BACK_REL}/config
mkdir ${ROLLED_BACK_REL}/public
mkdir ${ROLLED_BACK_REL}/bin
mkdir ${ROLLED_BACK_REL}/docs
-rename src ${ROLLED_BACK_REL}/src
-rename vendor ${ROLLED_BACK_REL}/vendor
-rename templates ${ROLLED_BACK_REL}/templates
-rename resources ${ROLLED_BACK_REL}/resources
-rename migrations ${ROLLED_BACK_REL}/migrations
-rename config/htaccess ${ROLLED_BACK_REL}/config/htaccess
-rename public/assets ${ROLLED_BACK_REL}/public/assets
-rename public/index.php ${ROLLED_BACK_REL}/public/index.php
-rename bin/doctrine ${ROLLED_BACK_REL}/bin/doctrine
-rename composer.json ${ROLLED_BACK_REL}/composer.json
-rename composer.lock ${ROLLED_BACK_REL}/composer.lock
-rename config/routes.php ${ROLLED_BACK_REL}/config/routes.php
-rename config/bootstrap.example.php ${ROLLED_BACK_REL}/config/bootstrap.example.php
-rename docs/sbom.cdx.json ${ROLLED_BACK_REL}/docs/sbom.cdx.json
-rename var/cache/twig ${ROLLED_BACK_REL}/cache-twig
-rename var/cache/doctrine ${ROLLED_BACK_REL}/cache-doctrine
rename ${BACKUP_REL}/src src
rename ${BACKUP_REL}/vendor vendor
rename ${BACKUP_REL}/templates templates
rename ${BACKUP_REL}/resources resources
rename ${BACKUP_REL}/migrations migrations
rename ${BACKUP_REL}/config/htaccess config/htaccess
rename ${BACKUP_REL}/public/assets public/assets
rename ${BACKUP_REL}/public/index.php public/index.php
rename ${BACKUP_REL}/bin/doctrine bin/doctrine
rename ${BACKUP_REL}/composer.json composer.json
rename ${BACKUP_REL}/composer.lock composer.lock
rename ${BACKUP_REL}/config/routes.php config/routes.php
rename ${BACKUP_REL}/config/bootstrap.example.php config/bootstrap.example.php
rename ${BACKUP_REL}/docs/sbom.cdx.json docs/sbom.cdx.json
EOF
        if [[ -f "$LOCAL_PREV_DEPLOYED_JSON" ]]; then
            printf 'put %s var/.deployed-release.json\n' "$LOCAL_PREV_DEPLOYED_JSON" >> "$ROLLBACK_BATCH"
        fi
    fi

    write_step "Rollback vorbereitet (${ROLLBACK_MODE}): ${BACKUP_REL} -> Live (${SFTP_USER}@${SFTP_HOST}:${REMOTE_DIR})"
    write_pass "Geschützt (unangetastet): config/bootstrap.php, config/.htpasswd, public/.htaccess, var/log/*"

    if [[ "$DRY_RUN" -eq 1 ]]; then
        write_warn "DRY-RUN aktiv – es werden KEINE Änderungen am Server ausgeführt."
        printf '\n--- Geplanter SFTP-Rollback-Batch (%s) ---\n' "$ROLLBACK_MODE"
        cat "$ROLLBACK_BATCH"
        printf -- '-------------------------------------\n'
        exit 0
    fi

    run_sftp_batch "$ROLLBACK_BATCH" || fail_deploy "SFTP-Rollback fehlgeschlagen."
    write_pass "Rollback (${ROLLBACK_MODE}) auf '${ROLLBACK_NAME}' abgeschlossen. Vorheriger Stand gesichert in ${ROLLED_BACK_REL}."
    exit 0
fi

# ==============================================================================
# MODUS A2: ERST-DEPLOYMENT (--initial)
# ==============================================================================
if [[ "$INITIAL_DEPLOY" -eq 1 ]]; then
    # 1. Release bauen oder vorhandenes Verzeichnis prüfen
    if [[ -z "$RELEASE_DIR" ]]; then
        BUILD_OUT_DIR="${TMP_WORK_DIR}/build-out"
        mkdir -p "$BUILD_OUT_DIR"
        BUILD_ARGS=(--output "$BUILD_OUT_DIR")
        [[ -n "$VERSION" ]] && BUILD_ARGS+=(--version "$VERSION")
        [[ "$WITH_CHECKS" -eq 1 ]] && BUILD_ARGS+=(--with-checks)
        [[ "$SKIP_AUDIT" -eq 1 ]] && BUILD_ARGS+=(--skip-audit)

        write_step "Erstelle Produktions-Release über scripts/build-release.sh"
        "${SCRIPT_DIR}/build-release.sh" "${BUILD_ARGS[@]}"

        MANIFEST_FILE="$(find "$BUILD_OUT_DIR" -maxdepth 1 -type f -name 'heartbeat-monitoring-*.manifest.json' | head -n 1)"
        [[ -n "$MANIFEST_FILE" && -f "$MANIFEST_FILE" ]] || fail_deploy "Build-Manifest nicht gefunden."
        RELEASE_NAME="$(php -r '$d = json_decode((string) file_get_contents($argv[1]), true); echo (string) ($d["release_name"] ?? "");' "$MANIFEST_FILE")"
        DEPLOY_VERSION="$(php -r '$d = json_decode((string) file_get_contents($argv[1]), true); echo (string) ($d["version"] ?? "");' "$MANIFEST_FILE")"
        DEPLOY_GIT_SHA="$(php -r '$d = json_decode((string) file_get_contents($argv[1]), true); echo (string) ($d["git_commit"] ?? "unknown");' "$MANIFEST_FILE")"
        RELEASE_DIR="${BUILD_OUT_DIR}/${RELEASE_NAME}"
    else
        if [[ "$RELEASE_DIR" =~ ^[A-Za-z]:[\\/] || "$RELEASE_DIR" =~ ^\\\\ ]]; then
            command -v wslpath >/dev/null 2>&1 || fail_deploy "Windows-Pfad angegeben, aber wslpath fehlt."
            RELEASE_DIR="$(wslpath -u "$RELEASE_DIR")"
        fi
        [[ -d "$RELEASE_DIR" ]] || fail_deploy "Release-Verzeichnis nicht gefunden: ${RELEASE_DIR}"
        RELEASE_DIR="$(cd "$RELEASE_DIR" && pwd)"
        DEPLOY_VERSION="${VERSION:-$(basename "$RELEASE_DIR" | sed 's/^heartbeat-monitoring-//')}"
        DEPLOY_GIT_SHA="external"
    fi

    # 2. Optional 2-Subdomain-public/.htaccess generieren
    PUBLIC_HTACCESS_SRC="${RELEASE_DIR}/public/.htaccess"
    HTACCESS_MODE="default-from-release"
    if [[ -n "$UI_HOST" && -n "$PING_HOST" ]]; then
        HT_TEMPLATE="${RELEASE_DIR}/config/htaccess/two-subdomain-shared-docroot.htaccess.example"
        [[ -f "$HT_TEMPLATE" ]] || fail_deploy "2-Subdomain-Vorlage fehlt im Release: ${HT_TEMPLATE}"
        PUBLIC_HTACCESS_SRC="${TMP_WORK_DIR}/generated-public.htaccess"
        php -r '
declare(strict_types=1);
$tpl = (string) file_get_contents($argv[1]);
$uiHost = $argv[2];
$pingHost = $argv[3];
$remoteDir = $argv[4];
$uiRegex = str_replace(".", "\\.", $uiHost);
$pingRegex = str_replace(".", "\\.", $pingHost);
$out = str_replace(
    [
        "ops-example\\.deinedomain\\.at",
        "ops-example.deinedomain.at",
        "hb\\.deinedomain\\.at",
        "hb.deinedomain.at",
        "/home/.sites/DEINE_SITE/heartbeat-monitoring",
    ],
    [
        $uiRegex,
        $uiHost,
        $pingRegex,
        $pingHost,
        $remoteDir,
    ],
    $tpl
);
file_put_contents($argv[5], $out);
' "$HT_TEMPLATE" "$UI_HOST" "$PING_HOST" "$REMOTE_DIR" "$PUBLIC_HTACCESS_SRC"
        HTACCESS_MODE="generated-2-subdomain (${UI_HOST} / ${PING_HOST})"
        write_pass "2-Subdomain public/.htaccess aus Vorlage generiert (${UI_HOST} / ${PING_HOST})."
    fi

    # 3. Initiales var/.deployed-release.json (inkl. Migrations- & SHA-256-Dateimanifest für künftige Delta-Updates)
    NEW_DEPLOYED_JSON="${TMP_WORK_DIR}/deployed-release.json"
    php -r '
declare(strict_types=1);

$releaseDir = rtrim($argv[1], "/");
$migFiles = glob($releaseDir . "/migrations/*.php");
if ($migFiles === false) { $migFiles = []; }
sort($migFiles, SORT_STRING);
$migrations = [];
foreach ($migFiles as $file) { $migrations[basename($file)] = hash_file("sha256", $file); }

$swapDirs = ["src", "vendor", "templates", "resources", "migrations", "config/htaccess", "public/assets"];
$swapFiles = [
    "public/index.php",
    "bin/doctrine",
    "composer.json",
    "composer.lock",
    "config/routes.php",
    "config/bootstrap.example.php",
    "docs/sbom.cdx.json",
];
$fileHashes = [];
foreach ($swapDirs as $dir) {
    $absDir = $releaseDir . "/" . $dir;
    if (!is_dir($absDir)) { continue; }
    $it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($absDir, FilesystemIterator::SKIP_DOTS));
    foreach ($it as $entry) {
        if (!$entry->isFile()) { continue; }
        $rel = substr(str_replace("\\", "/", $entry->getPathname()), strlen($releaseDir) + 1);
        $fileHashes[$rel] = hash_file("sha256", $entry->getPathname());
    }
}
foreach ($swapFiles as $relFile) {
    $absFile = $releaseDir . "/" . $relFile;
    if (is_file($absFile)) {
        $fileHashes[$relFile] = hash_file("sha256", $absFile);
    }
}
ksort($fileHashes, SORT_STRING);

$meta = [
    "schema_version"  => 2,
    "version"         => $argv[2],
    "git_commit"      => $argv[3],
    "deployed_at_utc" => $argv[4],
    "deploy_mode"     => "initial",
    "previous_backup" => null,
    "migrations"      => $migrations,
    "files"           => $fileHashes,
];
file_put_contents($argv[5], json_encode($meta, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR) . "\n");
' "$RELEASE_DIR" "$DEPLOY_VERSION" "$DEPLOY_GIT_SHA" "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$NEW_DEPLOYED_JSON"

    # 4. Strenger Pre-Flight-Check: Ziel darf KEINE bestehende Installation enthalten
    if [[ "$DRY_RUN" -eq 0 ]]; then
        write_step "Prüfe, dass Zielverzeichnis '${REMOTE_DIR}' noch keine bestehende Installation enthält"
        CHECK_DIR="${TMP_WORK_DIR}/initial-check"
        mkdir -p "$CHECK_DIR"
        INIT_PREFLIGHT_BATCH="${TMP_WORK_DIR}/initial-preflight.sftp"
        cat > "$INIT_PREFLIGHT_BATCH" <<EOF
pwd
-cd ${REMOTE_DIR}
-get config/bootstrap.php ${CHECK_DIR}/exists_bootstrap
-get var/.deployed-release.json ${CHECK_DIR}/exists_deployed
-get public/index.php ${CHECK_DIR}/exists_index
EOF
        run_sftp_batch "$INIT_PREFLIGHT_BATCH" || fail_deploy "SFTP-Verbindung fehlgeschlagen."

        for existing_marker in \
            "${CHECK_DIR}/exists_bootstrap:config/bootstrap.php" \
            "${CHECK_DIR}/exists_deployed:var/.deployed-release.json" \
            "${CHECK_DIR}/exists_index:public/index.php"; do
            local_f="${existing_marker%%:*}"
            remote_f="${existing_marker##*:}"
            if [[ -f "$local_f" ]]; then
                fail_deploy "SICHERHEITSSTOPP (--initial): '${REMOTE_DIR}/${remote_f}' existiert bereits! Für laufende Instanzen bitte den normalen Update-Modus (ohne --initial) verwenden."
            fi
        done
        write_pass "Zielverzeichnis ist frei von bestehender Installation."
    fi

    # 5. Vollständigen Initial-Upload-Batch erzeugen
    INIT_UPLOAD_BATCH="${TMP_WORK_DIR}/initial-upload.sftp"
    cat > "$INIT_UPLOAD_BATCH" <<EOF
-mkdir ${REMOTE_DIR}
cd ${REMOTE_DIR}
-mkdir bin
-mkdir config
-mkdir docs
-mkdir public
-mkdir var
-mkdir var/cache
-mkdir var/log
-mkdir var/deploy-staging
-mkdir var/deploy-backups
put -r ${RELEASE_DIR}/src
put -r ${RELEASE_DIR}/vendor
put -r ${RELEASE_DIR}/templates
put -r ${RELEASE_DIR}/resources
put -r ${RELEASE_DIR}/migrations
put ${RELEASE_DIR}/composer.json composer.json
put ${RELEASE_DIR}/composer.lock composer.lock
cd bin
put ${RELEASE_DIR}/bin/doctrine doctrine
cd ../config
put -r ${RELEASE_DIR}/config/htaccess
put ${RELEASE_DIR}/config/.htaccess .htaccess
put ${RELEASE_DIR}/config/routes.php routes.php
put ${RELEASE_DIR}/config/bootstrap.example.php bootstrap.example.php
cd ../docs
put ${RELEASE_DIR}/docs/sbom.cdx.json sbom.cdx.json
cd ../public
put -r ${RELEASE_DIR}/public/assets
put ${RELEASE_DIR}/public/index.php index.php
put ${PUBLIC_HTACCESS_SRC} .htaccess
cd ../var
put ${RELEASE_DIR}/var/.htaccess .htaccess
put ${RELEASE_DIR}/var/cache/.gitkeep cache/.gitkeep
put ${RELEASE_DIR}/var/log/.gitkeep log/.gitkeep
put ${NEW_DEPLOYED_JSON} .deployed-release.json
cd ..
-chmod 750 var/cache
-chmod 750 var/log
EOF

    if [[ "$DRY_RUN" -eq 1 ]]; then
        write_warn "DRY-RUN (--initial) aktiv – es werden KEINE Daten hochgeladen oder am Server verändert."
        printf '\n=== DRY-RUN Erst-Deployment Zusammenfassung ===\n'
        printf '  Ziel-Server     : %s@%s:%s\n' "$SFTP_USER" "$SFTP_HOST" "$SFTP_PORT"
        printf '  Remote-Ordner   : %s\n' "$REMOTE_DIR"
        printf '  Version         : %s (Commit: %s)\n' "$DEPLOY_VERSION" "$DEPLOY_GIT_SHA"
        printf '  public/.htaccess: %s\n' "$HTACCESS_MODE"
        printf '  Pre-Flight-Sperre: bricht ab falls config/bootstrap.php, var/.deployed-release.json oder public/index.php existiert\n'
        printf '\n--- Geplanter Initial-Upload-Batch ---\n'
        cat "$INIT_UPLOAD_BATCH"
        if [[ -n "$UI_HOST" ]]; then
            printf '\n--- Generierte public/.htaccess (Auszug RewriteCond/Rule) ---\n'
            grep -nE 'ops-|hb\.|RewriteCond|RewriteRule' "$PUBLIC_HTACCESS_SRC" || true
        fi
        printf '\n--- Initiales var/.deployed-release.json (Zusammenfassung) ---\n'
        php -r '
$d = json_decode((string) file_get_contents($argv[1]), true);
$d["files_count"] = is_array($d["files"] ?? null) ? count($d["files"]) : 0;
unset($d["files"]);
echo json_encode($d, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n";
' "$NEW_DEPLOYED_JSON"
        exit 0
    fi

    write_step "Lade vollständiges Produktions-Release nach ${REMOTE_DIR} hoch..."
    run_sftp_batch "$INIT_UPLOAD_BATCH" || fail_deploy "Initialer SFTP-Upload fehlgeschlagen."
    write_pass "Erst-Deployment von '${DEPLOY_VERSION}' abgeschlossen!"

    printf '\n%bNächste manuelle Schritte auf dem Server (einmalig):%b\n' "$COLOR_GREEN" "$COLOR_RESET"
    printf '  1. config/bootstrap.php aus config/bootstrap.example.php anlegen (DB-Daten + 256-Bit-Master-Key) und chmod 600 setzen.\n'
    if [[ -z "$UI_HOST" ]]; then
        printf '  2. public/.htaccess aus config/htaccess/two-subdomain-shared-docroot.htaccess.example an deine 2 Subdomains anpassen.\n'
        printf '  3. Im Browser https://<deine-ui-subdomain>/setup aufrufen und Ersteinrichtung abschließen.\n'
    else
        printf '  2. public/.htaccess wurde bereits für %s / %s erzeugt (optional .htpasswd-Block aktivieren).\n' "$UI_HOST" "$PING_HOST"
        printf '  3. Im Browser https://%s/setup aufrufen und Ersteinrichtung abschließen.\n' "$UI_HOST"
    fi
    printf '\nAlle künftigen Updates laufen danach über ./scripts/deploy-update.sh (ohne --initial).\n'
    exit 0
fi

# ==============================================================================
# MODUS B: PRODUKTIONS-UPDATE (SFTP-STAGING-SWAP)
# ==============================================================================

# 1. Release bauen oder vorhandenes Verzeichnis prüfen
if [[ -z "$RELEASE_DIR" ]]; then
    BUILD_OUT_DIR="${TMP_WORK_DIR}/build-out"
    mkdir -p "$BUILD_OUT_DIR"
    BUILD_ARGS=(--output "$BUILD_OUT_DIR")
    if [[ -n "$VERSION" ]]; then
        BUILD_ARGS+=(--version "$VERSION")
    fi
    if [[ "$WITH_CHECKS" -eq 1 ]]; then
        BUILD_ARGS+=(--with-checks)
    fi
    if [[ "$SKIP_AUDIT" -eq 1 ]]; then
        BUILD_ARGS+=(--skip-audit)
    fi

    write_step "Erstelle Produktions-Release über scripts/build-release.sh"
    "${SCRIPT_DIR}/build-release.sh" "${BUILD_ARGS[@]}"

    MANIFEST_FILE="$(find "$BUILD_OUT_DIR" -maxdepth 1 -type f -name 'heartbeat-monitoring-*.manifest.json' | head -n 1)"
    [[ -n "$MANIFEST_FILE" && -f "$MANIFEST_FILE" ]] || fail_deploy "Build-Manifest nicht gefunden."
    RELEASE_NAME="$(php -r '$d = json_decode((string) file_get_contents($argv[1]), true); echo (string) ($d["release_name"] ?? "");' "$MANIFEST_FILE")"
    DEPLOY_VERSION="$(php -r '$d = json_decode((string) file_get_contents($argv[1]), true); echo (string) ($d["version"] ?? "");' "$MANIFEST_FILE")"
    DEPLOY_GIT_SHA="$(php -r '$d = json_decode((string) file_get_contents($argv[1]), true); echo (string) ($d["git_commit"] ?? "unknown");' "$MANIFEST_FILE")"
    RELEASE_DIR="${BUILD_OUT_DIR}/${RELEASE_NAME}"
else
    if [[ "$RELEASE_DIR" =~ ^[A-Za-z]:[\\/] || "$RELEASE_DIR" =~ ^\\\\ ]]; then
        command -v wslpath >/dev/null 2>&1 || fail_deploy "Windows-Pfad angegeben, aber wslpath fehlt."
        RELEASE_DIR="$(wslpath -u "$RELEASE_DIR")"
    fi
    [[ -d "$RELEASE_DIR" ]] || fail_deploy "Release-Verzeichnis nicht gefunden: ${RELEASE_DIR}"
    RELEASE_DIR="$(cd "$RELEASE_DIR" && pwd)"
    DEPLOY_VERSION="${VERSION:-$(basename "$RELEASE_DIR" | sed 's/^heartbeat-monitoring-//')}"
    DEPLOY_GIT_SHA="external"
fi

if [[ ! "$DEPLOY_VERSION" =~ ^[A-Za-z0-9._-]{1,64}$ ]]; then
    fail_deploy "Ungültige Release-Version '${DEPLOY_VERSION}'."
fi

# 2. Geschützten Update-Payload zusammenstellen (EXPLICIT OHNE public/.htaccess & instanz-spezifische Dateien!)
PAYLOAD_DIR="${TMP_WORK_DIR}/payload"
mkdir -p "$PAYLOAD_DIR/config" "$PAYLOAD_DIR/public" "$PAYLOAD_DIR/bin" "$PAYLOAD_DIR/docs"

write_step "Erstelle geschützten Update-Payload (ohne config/bootstrap.php, config/.htpasswd, public/.htaccess, var/log)"

SWAP_DIRS=(
    'src'
    'vendor'
    'templates'
    'resources'
    'migrations'
    'config/htaccess'
    'public/assets'
)

SWAP_FILES=(
    'public/index.php'
    'bin/doctrine'
    'composer.json'
    'composer.lock'
    'config/routes.php'
    'config/bootstrap.example.php'
    'docs/sbom.cdx.json'
)

for rel_dir in "${SWAP_DIRS[@]}"; do
    [[ -d "${RELEASE_DIR}/${rel_dir}" ]] || fail_deploy "Pflichtverzeichnis fehlt im Release: ${rel_dir}"
    mkdir -p "${PAYLOAD_DIR}/${rel_dir}"
    cp -a "${RELEASE_DIR}/${rel_dir}/." "${PAYLOAD_DIR}/${rel_dir}/"
done

for rel_file in "${SWAP_FILES[@]}"; do
    [[ -f "${RELEASE_DIR}/${rel_file}" ]] || fail_deploy "Pflichtdatei fehlt im Release: ${rel_file}"
    mkdir -p "$(dirname "${PAYLOAD_DIR}/${rel_file}")"
    cp -p "${RELEASE_DIR}/${rel_file}" "${PAYLOAD_DIR}/${rel_file}"
done

# Zusätzliche Defense-in-Depth-Prüfung: KEINE geschützte Instanz-Datei darf im Update-Payload liegen
for protected_path in \
    'config/bootstrap.php' \
    'config/.htpasswd' \
    'public/.htaccess' \
    'var/log' \
    'var/cache'; do
    if [[ -e "${PAYLOAD_DIR}/${protected_path}" ]]; then
        fail_deploy "SICHERHEITSSTOPP: Geschützter Pfad '${protected_path}' im Update-Payload gefunden!"
    fi
done
write_pass "Update-Payload verifiziert: alle instanz-spezifischen Dateien bleiben unangetastet."

# 3. Lokale Migrations- & SHA-256-Dateihashes berechnen & neues var/.deployed-release.json vorbereiten
STAGE_NAME="stage-${TIMESTAMP_UTC}-${DEPLOY_VERSION}"
PREV_NAME="prev-${TIMESTAMP_UTC}-${DEPLOY_VERSION}"
STAGE_REL="var/deploy-staging/${STAGE_NAME}"
PREV_REL="var/deploy-backups/${PREV_NAME}"
NEW_DEPLOYED_JSON="${TMP_WORK_DIR}/deployed-release.json"

php -r '
declare(strict_types=1);

$payloadDir = rtrim($argv[1], "/");
$migFiles = glob($payloadDir . "/migrations/*.php");
if ($migFiles === false) {
    $migFiles = [];
}
sort($migFiles, SORT_STRING);
$migrations = [];
foreach ($migFiles as $file) {
    $migrations[basename($file)] = hash_file("sha256", $file);
}

$fileHashes = [];
$it = new RecursiveIteratorIterator(
    new RecursiveDirectoryIterator($payloadDir, FilesystemIterator::SKIP_DOTS)
);
foreach ($it as $entry) {
    if (!$entry->isFile()) {
        continue;
    }
    $rel = substr(str_replace("\\", "/", $entry->getPathname()), strlen($payloadDir) + 1);
    $fileHashes[$rel] = hash_file("sha256", $entry->getPathname());
}
ksort($fileHashes, SORT_STRING);

$meta = [
    "schema_version"  => 2,
    "version"         => $argv[2],
    "git_commit"      => $argv[3],
    "deployed_at_utc" => $argv[4],
    "deploy_mode"     => "full",
    "previous_backup" => $argv[5],
    "migrations"      => $migrations,
    "files"           => $fileHashes,
];

file_put_contents(
    $argv[6],
    json_encode($meta, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR) . "\n"
);
' "$PAYLOAD_DIR" "$DEPLOY_VERSION" "$DEPLOY_GIT_SHA" "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$PREV_NAME" "$NEW_DEPLOYED_JSON"

# 4. Pre-Flight-Check am Server (config/bootstrap.php + var/.deployed-release.json)
REMOTE_DEPLOYED_JSON="${TMP_WORK_DIR}/remote-deployed-release.json"

if [[ -n "$SIMULATE_DEPLOYED_JSON" ]]; then
    [[ -f "$SIMULATE_DEPLOYED_JSON" ]] || fail_deploy "Simulierte Remote-JSON nicht gefunden: ${SIMULATE_DEPLOYED_JSON}"
    cp "$SIMULATE_DEPLOYED_JSON" "$REMOTE_DEPLOYED_JSON"
elif [[ "$DRY_RUN" -eq 0 ]]; then
    write_step "Prüfe Zielinstallation am Server (config/bootstrap.php & var/.deployed-release.json)"
    PREFLIGHT_BATCH="${TMP_WORK_DIR}/preflight.sftp"
    cat > "$PREFLIGHT_BATCH" <<EOF
cd ${REMOTE_DIR}
ls config/bootstrap.php
-get var/.deployed-release.json ${REMOTE_DEPLOYED_JSON}
EOF
    run_sftp_batch "$PREFLIGHT_BATCH" || fail_deploy "Pre-Flight fehlgeschlagen: '${REMOTE_DIR}/config/bootstrap.php' existiert nicht oder SFTP-Login fehlgeschlagen. Für Erst-Deployments bitte docs/world4you-deployment-checklist.md verwenden."
    write_pass "Bestehende Produktionsinstallation erkannt (config/bootstrap.php vorhanden)."
fi

# 5. Migrations-Schutz (Breaking-Change-Check)
if [[ -f "$REMOTE_DEPLOYED_JSON" ]]; then
    write_step "Vergleiche Datenbank-Migrationen gegen produktiven Stand (var/.deployed-release.json)"
    MIG_CHECK_STATUS=0
    php -r '
declare(strict_types=1);

$remote = json_decode((string) file_get_contents($argv[1]), true);
$local  = json_decode((string) file_get_contents($argv[2]), true);
if (!is_array($remote) || !is_array($local)) {
    fwrite(STDERR, "Konnte .deployed-release.json nicht parsen.\n");
    exit(1);
}

$remoteMigs = is_array($remote["migrations"] ?? null) ? $remote["migrations"] : [];
$localMigs  = is_array($local["migrations"] ?? null) ? $local["migrations"] : [];

$changes = [];
foreach ($localMigs as $name => $hash) {
    if (!array_key_exists($name, $remoteMigs)) {
        $changes[] = "NEU: {$name}";
    } elseif ($remoteMigs[$name] !== $hash) {
        $changes[] = "GEAENDERT: {$name}";
    }
}
foreach ($remoteMigs as $name => $hash) {
    if (!array_key_exists($name, $localMigs)) {
        $changes[] = "ENTFERNT: {$name}";
    }
}

if (count($changes) > 0) {
    fwrite(STDERR, "Datenbank-Migrationen haben sich gegenüber der laufenden Version (" . (string) ($remote["version"] ?? "unbekannt") . ") geändert:\n");
    foreach ($changes as $c) {
        fwrite(STDERR, "  - {$c}\n");
    }
    exit(2);
}
echo "OK:" . count($localMigs);
' "$REMOTE_DEPLOYED_JSON" "$NEW_DEPLOYED_JSON" || MIG_CHECK_STATUS=$?

    if [[ "$MIG_CHECK_STATUS" -eq 2 ]]; then
        if [[ "$ALLOW_MIGRATIONS" -eq 1 ]]; then
            write_warn "Migrations-Änderungen erkannt, aber per --allow-migrations explizit freigegeben. Bitte anschließend DB-Migrationen ausführen!"
        else
            fail_deploy "ABBRUCH (Breaking-Change-Schutz): Neue/geänderte DB-Migrationen erkannt! Bitte zuerst ein .hbbak-Backup über /admin/backup erstellen, Migrationen planen und ggf. mit --allow-migrations erneut ausführen." 2
        fi
    elif [[ "$MIG_CHECK_STATUS" -ne 0 ]]; then
        fail_deploy "Migrations-Vergleich fehlgeschlagen (Exit ${MIG_CHECK_STATUS})."
    else
        write_pass "Keine Datenbank-Migrations-Änderungen erkannt – sicheres Code-/Paket-Update."
    fi
else
    write_warn "Keine vorherige var/.deployed-release.json am Server gefunden (erstmaliges skriptgestütztes Update – Migrations-Diff entfällt diesmal)."
fi

# 6. Deploy-Modus bestimmen (Delta vs. No-Op vs. Full-Swap) & SFTP-Batches generieren
UPLOAD_BATCH="${TMP_WORK_DIR}/upload.sftp"
SWAP_BATCH="${TMP_WORK_DIR}/swap.sftp"
ROLLBACK_MANIFEST_FILE="${TMP_WORK_DIR}/rollback-manifest.json"
DELTA_SUMMARY_JSON="${TMP_WORK_DIR}/delta-summary.json"

DEPLOY_MODE="$(php -r '
declare(strict_types=1);

$remoteJsonFile       = $argv[1];
$localJsonFile        = $argv[2];
$forceFull            = ((int) $argv[3]) === 1;
$deltaMaxFiles        = (int) $argv[4];
$remoteDir            = $argv[5];
$payloadDir           = rtrim($argv[6], "/");
$stageRel             = $argv[7];
$prevRel              = $argv[8];
$uploadBatchPath      = $argv[9];
$swapBatchPath        = $argv[10];
$rollbackManifestPath = $argv[11];
$summaryJsonPath      = $argv[12];

$local = json_decode((string) file_get_contents($localJsonFile), true);
if (!is_array($local) || !is_array($local["files"] ?? null)) {
    fwrite(STDERR, "Konnte lokales Release-Manifest nicht lesen.\n");
    exit(1);
}

$localFiles = $local["files"];
$remote = is_file($remoteJsonFile) ? json_decode((string) file_get_contents($remoteJsonFile), true) : null;
$remoteFiles = (is_array($remote) && is_array($remote["files"] ?? null) && count($remote["files"]) > 0)
    ? $remote["files"]
    : null;

$allowedDirPrefixes = [
    "src/",
    "vendor/",
    "templates/",
    "resources/",
    "migrations/",
    "config/htaccess/",
    "public/assets/",
];
$topProtectedDirs = [
    "src" => true,
    "vendor" => true,
    "templates" => true,
    "resources" => true,
    "migrations" => true,
    "config" => true,
    "config/htaccess" => true,
    "public" => true,
    "public/assets" => true,
    "bin" => true,
    "docs" => true,
];
$allowedSingleFiles = [
    "public/index.php" => true,
    "bin/doctrine" => true,
    "composer.json" => true,
    "composer.lock" => true,
    "config/routes.php" => true,
    "config/bootstrap.example.php" => true,
    "docs/sbom.cdx.json" => true,
];

$isSafePath = static function (mixed $path) use ($allowedDirPrefixes, $allowedSingleFiles): bool {
    if (!is_string($path) || $path === "" || str_starts_with($path, "/") || str_contains($path, "..")) {
        return false;
    }
    if (preg_match("/[\\x00-\\x1F\\x7F\\s\"'\''\\\\]/", $path) === 1) {
        return false;
    }
    if (isset($allowedSingleFiles[$path])) {
        return true;
    }
    foreach ($allowedDirPrefixes as $prefix) {
        if (str_starts_with($path, $prefix) && strlen($path) > strlen($prefix)) {
            return true;
        }
    }
    return false;
};

$writeSummary = static function (array $summary) use ($summaryJsonPath): void {
    file_put_contents($summaryJsonPath, json_encode($summary, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR) . "\n");
};

if ($forceFull) {
    $writeSummary([
        "mode" => "full",
        "reason" => "forced_full",
        "total_files" => count($localFiles),
        "added" => [],
        "modified" => [],
        "deleted" => [],
        "unchanged_count" => 0,
    ]);
    echo "full";
    exit(0);
}

if ($remoteFiles === null) {
    $writeSummary([
        "mode" => "full",
        "reason" => is_file($remoteJsonFile) ? "no_baseline_files" : "no_remote_manifest",
        "total_files" => count($localFiles),
        "added" => [],
        "modified" => [],
        "deleted" => [],
        "unchanged_count" => 0,
    ]);
    echo "full";
    exit(0);
}

$added = [];
$modified = [];
$deleted = [];
$unchangedCount = 0;

foreach ($localFiles as $rel => $hash) {
    if (!$isSafePath($rel) || !is_string($hash)) {
        fwrite(STDERR, "Unsicherer lokaler Dateipfad: " . (string) $rel . "\n");
        exit(1);
    }
    if (!array_key_exists($rel, $remoteFiles)) {
        $added[] = $rel;
    } elseif ($remoteFiles[$rel] !== $hash) {
        $modified[] = $rel;
    } else {
        $unchangedCount++;
    }
}

foreach ($remoteFiles as $rel => $hash) {
    if (!$isSafePath($rel)) {
        fwrite(STDERR, "Unsicherer Remote-Dateipfad in var/.deployed-release.json: " . (string) $rel . "\n");
        exit(1);
    }
    if (!array_key_exists($rel, $localFiles)) {
        $deleted[] = $rel;
    }
}

sort($added, SORT_STRING);
sort($modified, SORT_STRING);
sort($deleted, SORT_STRING);

$totalChanges = count($added) + count($modified) + count($deleted);

if ($totalChanges === 0) {
    $writeSummary([
        "mode" => "noop",
        "reason" => "no_changes",
        "total_files" => count($localFiles),
        "added" => [],
        "modified" => [],
        "deleted" => [],
        "unchanged_count" => $unchangedCount,
    ]);
    echo "noop";
    exit(0);
}

if ($totalChanges > $deltaMaxFiles) {
    $writeSummary([
        "mode" => "full",
        "reason" => "threshold_exceeded",
        "total_files" => count($localFiles),
        "added" => $added,
        "modified" => $modified,
        "deleted" => $deleted,
        "unchanged_count" => $unchangedCount,
    ]);
    echo "full";
    exit(0);
}

// Delta-Modus: deploy_mode im neuen Manifest aktualisieren
$local["deploy_mode"] = "delta";
file_put_contents($localJsonFile, json_encode($local, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR) . "\n");

// Delta-Rollback-Manifest schreiben
$rbManifest = [
    "schema_version"   => 1,
    "mode"             => "delta",
    "version"          => (string) ($local["version"] ?? ""),
    "previous_version" => is_string($remote["version"] ?? null) ? $remote["version"] : "unknown",
    "created_at_utc"   => (string) ($local["deployed_at_utc"] ?? ""),
    "added"            => $added,
    "modified"         => $modified,
    "deleted"          => $deleted,
];
file_put_contents($rollbackManifestPath, json_encode($rbManifest, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR) . "\n");

$collectDirsAsc = static function (array $paths): array {
    $dirs = [];
    foreach ($paths as $p) {
        $dir = dirname((string) $p);
        while ($dir !== "." && $dir !== "" && $dir !== "/") {
            $dirs[$dir] = substr_count($dir, "/");
            $dir = dirname($dir);
        }
    }
    asort($dirs, SORT_NUMERIC);
    return array_keys($dirs);
};

$collectDirsDesc = static function (array $paths) use ($collectDirsAsc): array {
    return array_reverse($collectDirsAsc($paths));
};

// 1. Delta-Upload-Batch (nur added + modified nach Staging)
$toUpload = array_merge($added, $modified);
sort($toUpload, SORT_STRING);
$uploadLines = [
    "cd " . $remoteDir,
    "-mkdir var/deploy-staging",
    "-mkdir var/deploy-backups",
    "mkdir " . $stageRel,
];
foreach ($collectDirsAsc($toUpload) as $dir) {
    $uploadLines[] = "-mkdir " . $stageRel . "/" . $dir;
}
foreach ($toUpload as $rel) {
    $uploadLines[] = "put " . $payloadDir . "/" . $rel . " " . $stageRel . "/" . $rel;
}
file_put_contents($uploadBatchPath, implode("\n", $uploadLines) . "\n");

// 2. Delta-Swap-Batch (Backup modified+deleted, rename added+modified, Cache-Invalidierung, Manifeste)
$toBackup = array_merge($modified, $deleted);
sort($toBackup, SORT_STRING);
$swapLines = [
    "cd " . $remoteDir,
    "mkdir " . $prevRel,
];
foreach ($collectDirsAsc($toBackup) as $dir) {
    $swapLines[] = "-mkdir " . $prevRel . "/" . $dir;
}
foreach ($toBackup as $rel) {
    $swapLines[] = "-rename " . $rel . " " . $prevRel . "/" . $rel;
}
foreach ($collectDirsAsc($added) as $dir) {
    $swapLines[] = "-mkdir " . $dir;
}
foreach ($toUpload as $rel) {
    $swapLines[] = "rename " . $stageRel . "/" . $rel . " " . $rel;
}
foreach ($collectDirsDesc($toUpload) as $dir) {
    $swapLines[] = "-rmdir " . $stageRel . "/" . $dir;
}
$swapLines[] = "-rmdir " . $stageRel;

foreach ($collectDirsDesc($deleted) as $dir) {
    if (!isset($topProtectedDirs[$dir])) {
        $swapLines[] = "-rmdir " . $dir;
    }
}

$swapLines[] = "-rename var/cache/twig " . $prevRel . "/cache-twig";
$swapLines[] = "-rename var/cache/doctrine " . $prevRel . "/cache-doctrine";
$swapLines[] = "put " . $rollbackManifestPath . " " . $prevRel . "/rollback-manifest.json";
$swapLines[] = "put " . $remoteJsonFile . " " . $prevRel . "/previous-deployed-release.json";
$swapLines[] = "put " . $localJsonFile . " var/.deployed-release.json";
file_put_contents($swapBatchPath, implode("\n", $swapLines) . "\n");

$writeSummary([
    "mode" => "delta",
    "reason" => "delta_active",
    "total_files" => count($localFiles),
    "added" => $added,
    "modified" => $modified,
    "deleted" => $deleted,
    "unchanged_count" => $unchangedCount,
]);
echo "delta";
' "$REMOTE_DEPLOYED_JSON" "$NEW_DEPLOYED_JSON" "$FORCE_FULL" "$DELTA_MAX_FILES" "$REMOTE_DIR" "$PAYLOAD_DIR" "$STAGE_REL" "$PREV_REL" "$UPLOAD_BATCH" "$SWAP_BATCH" "$ROLLBACK_MANIFEST_FILE" "$DELTA_SUMMARY_JSON")" || fail_deploy "Delta-Berechnung fehlgeschlagen."

if [[ "$DEPLOY_MODE" == "noop" ]]; then
    write_pass "Keine geänderten Dateien gegenüber dem produktiven Stand erkannt (0 Änderungen) – Upload übersprungen."
    printf '  Hinweis: Für einen erzwungenen Voll-Upload bitte --full verwenden.\n'
    exit 0
fi

if [[ "$DEPLOY_MODE" == "full" ]]; then
    DELTA_REASON="$(php -r '$d = json_decode((string) file_get_contents($argv[1]), true); echo (string) ($d["reason"] ?? "");' "$DELTA_SUMMARY_JSON")"
    case "$DELTA_REASON" in
        forced_full)
            write_step "Update-Modus: Full-Swap (explizit via --full angefordert)"
            ;;
        no_baseline_files|no_remote_manifest)
            write_warn "Update-Modus: Full-Swap (einmalige SHA-256-Baseline wird erstellt – ab dem nächsten Update läuft der schnelle Delta-Modus)."
            ;;
        threshold_exceeded)
            write_warn "Update-Modus: Full-Swap (> ${DELTA_MAX_FILES} geänderte Dateien – automatischer Wechsel auf atomaren Verzeichnis-Swap)."
            ;;
    esac

    cat > "$UPLOAD_BATCH" <<EOF
cd ${REMOTE_DIR}
-mkdir var/deploy-staging
-mkdir var/deploy-backups
mkdir ${STAGE_REL}
mkdir ${STAGE_REL}/config
mkdir ${STAGE_REL}/public
mkdir ${STAGE_REL}/bin
mkdir ${STAGE_REL}/docs
cd ${STAGE_REL}
put -r "${PAYLOAD_DIR}/src"
put -r "${PAYLOAD_DIR}/vendor"
put -r "${PAYLOAD_DIR}/templates"
put -r "${PAYLOAD_DIR}/resources"
put -r "${PAYLOAD_DIR}/migrations"
cd config
put -r "${PAYLOAD_DIR}/config/htaccess"
put "${PAYLOAD_DIR}/config/routes.php" routes.php
put "${PAYLOAD_DIR}/config/bootstrap.example.php" bootstrap.example.php
cd ../public
put -r "${PAYLOAD_DIR}/public/assets"
put "${PAYLOAD_DIR}/public/index.php" index.php
cd ../bin
put "${PAYLOAD_DIR}/bin/doctrine" doctrine
cd ../docs
put "${PAYLOAD_DIR}/docs/sbom.cdx.json" sbom.cdx.json
cd ..
put "${PAYLOAD_DIR}/composer.json" composer.json
put "${PAYLOAD_DIR}/composer.lock" composer.lock
EOF

    cat > "$SWAP_BATCH" <<EOF
cd ${REMOTE_DIR}
mkdir ${PREV_REL}
mkdir ${PREV_REL}/config
mkdir ${PREV_REL}/public
mkdir ${PREV_REL}/bin
mkdir ${PREV_REL}/docs
-rename src ${PREV_REL}/src
-rename vendor ${PREV_REL}/vendor
-rename templates ${PREV_REL}/templates
-rename resources ${PREV_REL}/resources
-rename migrations ${PREV_REL}/migrations
-rename config/htaccess ${PREV_REL}/config/htaccess
-rename public/assets ${PREV_REL}/public/assets
-rename public/index.php ${PREV_REL}/public/index.php
-rename bin/doctrine ${PREV_REL}/bin/doctrine
-rename composer.json ${PREV_REL}/composer.json
-rename composer.lock ${PREV_REL}/composer.lock
-rename config/routes.php ${PREV_REL}/config/routes.php
-rename config/bootstrap.example.php ${PREV_REL}/config/bootstrap.example.php
-rename docs/sbom.cdx.json ${PREV_REL}/docs/sbom.cdx.json
-rename var/cache/twig ${PREV_REL}/cache-twig
-rename var/cache/doctrine ${PREV_REL}/cache-doctrine
rename ${STAGE_REL}/src src
rename ${STAGE_REL}/vendor vendor
rename ${STAGE_REL}/templates templates
rename ${STAGE_REL}/resources resources
rename ${STAGE_REL}/migrations migrations
rename ${STAGE_REL}/config/htaccess config/htaccess
rename ${STAGE_REL}/public/assets public/assets
rename ${STAGE_REL}/public/index.php public/index.php
rename ${STAGE_REL}/bin/doctrine bin/doctrine
rename ${STAGE_REL}/composer.json composer.json
rename ${STAGE_REL}/composer.lock composer.lock
rename ${STAGE_REL}/config/routes.php config/routes.php
rename ${STAGE_REL}/config/bootstrap.example.php config/bootstrap.example.php
rename ${STAGE_REL}/docs/sbom.cdx.json docs/sbom.cdx.json
-rmdir ${STAGE_REL}/config
-rmdir ${STAGE_REL}/public
-rmdir ${STAGE_REL}/bin
-rmdir ${STAGE_REL}/docs
-rmdir ${STAGE_REL}
put "${NEW_DEPLOYED_JSON}" var/.deployed-release.json
EOF
    if [[ -f "$REMOTE_DEPLOYED_JSON" ]]; then
        printf 'put "%s" %s/previous-deployed-release.json\n' "$REMOTE_DEPLOYED_JSON" "$PREV_REL" >> "$SWAP_BATCH"
    fi
else
    php -r '
$s = json_decode((string) file_get_contents($argv[1]), true);
printf("    [OK] Update-Modus: Delta-Update (+%d neu, ~%d geändert, -%d gelöscht, %d unverändert übersprungen)\n",
    count($s["added"] ?? []),
    count($s["modified"] ?? []),
    count($s["deleted"] ?? []),
    (int) ($s["unchanged_count"] ?? 0)
);
foreach (($s["added"] ?? []) as $p)    { printf("         + %s\n", $p); }
foreach (($s["modified"] ?? []) as $p) { printf("         ~ %s\n", $p); }
foreach (($s["deleted"] ?? []) as $p)  { printf("         - %s\n", $p); }
' "$DELTA_SUMMARY_JSON"
fi

if [[ "$DRY_RUN" -eq 1 ]]; then
    write_warn "DRY-RUN aktiv – es werden KEINE Daten hochgeladen oder am Server verändert."
    printf '\n=== DRY-RUN Zusammenfassung ===\n'
    printf '  Ziel-Server     : %s@%s:%s\n' "$SFTP_USER" "$SFTP_HOST" "$SFTP_PORT"
    printf '  Remote-Ordner   : %s\n' "$REMOTE_DIR"
    printf '  Version         : %s (Commit: %s)\n' "$DEPLOY_VERSION" "$DEPLOY_GIT_SHA"
    printf '  Update-Modus    : %s\n' "$DEPLOY_MODE"
    printf '  Staging-Pfad    : %s\n' "$STAGE_REL"
    printf '  Rollback-Backup : %s\n' "$PREV_REL"
    printf '  Geschützt       : config/bootstrap.php, config/.htpasswd, public/.htaccess, var/log/*\n'
    printf '\n--- Geplanter Upload-Batch ---\n'
    cat "$UPLOAD_BATCH"
    printf '\n--- Geplanter Swap-Batch ---\n'
    cat "$SWAP_BATCH"
    printf '\n--- Neues var/.deployed-release.json (Zusammenfassung) ---\n'
    php -r '
$d = json_decode((string) file_get_contents($argv[1]), true);
$d["files_count"] = is_array($d["files"] ?? null) ? count($d["files"]) : 0;
unset($d["files"]);
echo json_encode($d, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n";
' "$NEW_DEPLOYED_JSON"
    exit 0
fi

# 7. Upload ins Staging-Verzeichnis (Live-Site läuft währenddessen ungestört weiter)
write_step "Lade Update-Payload (${DEPLOY_MODE}) unterbrechungsfrei nach ${STAGE_REL} hoch..."
run_sftp_batch "$UPLOAD_BATCH" || fail_deploy "SFTP-Upload ins Staging-Verzeichnis fehlgeschlagen. Die laufende Produktionsinstanz wurde NICHT verändert!"
write_pass "Upload ins Staging-Verzeichnis abgeschlossen."

# 8. Schneller Swap + Cache-Invalidierung
write_step "Führe ${DEPLOY_MODE}-Swap & Cache-Invalidierung aus..."
run_sftp_batch "$SWAP_BATCH" || fail_deploy "SFTP-Swap fehlgeschlagen! Prüfe den Zustand und nutze ggf. --rollback ${PREV_NAME}."
write_pass "Produktions-Update auf '${DEPLOY_VERSION}' (${DEPLOY_MODE}) erfolgreich live geschaltet!"

# 8b. Optionale automatische Datenbank-Migration nach dem Swap (E-006)
if [[ "$ALLOW_MIGRATIONS" -eq 1 ]]; then
    if [[ -n "$PING_HOST" ]]; then
        run_remote_db_task "migrate" 0
    else
        write_warn "--allow-migrations aktiv, aber kein --ping-host angegeben – DB-Migrationen wurden noch nicht automatisch ausgeführt."
        write_warn "Ausstehende Migrationen direkt ausführen mit:"
        write_warn "  ./scripts/deploy-update.sh --db-migrate --host ${SFTP_HOST} --user ${SFTP_USER} --remote-dir ${REMOTE_DIR} --ping-host <ping-subdomain>"
    fi
fi

# 9. Optionaler Post-Deploy-Health-Check
if [[ -n "$HEALTH_URL" ]]; then
    if command -v curl >/dev/null 2>&1; then
        write_step "Prüfe Live-Erreichbarkeit: ${HEALTH_URL}"
        HTTP_CODE="$(curl --http1.1 -sS -o /dev/null -w '%{http_code}' --max-time 15 "$HEALTH_URL" || echo "000")"
        if [[ "$HTTP_CODE" == "200" || "$HTTP_CODE" == "302" || "$HTTP_CODE" == "401" ]]; then
            write_pass "Health-Check erfolgreich (HTTP ${HTTP_CODE})."
        else
            write_warn "Health-Check meldete HTTP ${HTTP_CODE}! Bitte sofort prüfen und ggf. Rollback ausführen."
        fi
    else
        write_warn "curl nicht gefunden – Health-Check übersprungen."
    fi
fi

printf '\n%bUpdate erfolgreich abgeschlossen!%b\n' "$COLOR_GREEN" "$COLOR_RESET"
printf '  Live-Version    : %s\n' "$DEPLOY_VERSION"
printf '  Rollback-Backup : %s/%s\n' "$REMOTE_DIR" "$PREV_REL"
printf '  Notfall-Rollback:\n'
printf '    ./scripts/deploy-update.sh --host %s --user %s --port %s --remote-dir %s%s --rollback %s\n' \
    "$SFTP_HOST" "$SFTP_USER" "$SFTP_PORT" "$REMOTE_DIR" \
    "${IDENTITY_FILE:+ -i ${IDENTITY_FILE}}" "$PREV_NAME"
