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
#     - Unterbrechungsfreier Upload nach `var/deploy-staging/stage-<ts>-<ver>/`,
#       danach atomarer Verzeichnis-Tausch per SFTP-`rename` (< 1 s) inkl.
#       Invalidierung von `var/cache/twig` & `var/cache/doctrine`.
#     - Vorheriger Stand landet in `var/deploy-backups/prev-<ts>-<ver>/` fü
#       sofortiges `--rollback <prev-name>`.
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
DB_ACTION=""
FORCE_RESET_DB=0
YES_FORCE_RESET_DB=0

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
Verwendung: ./scripts/deploy-update.sh --host <HOST> --user <USER> --remote-dir <PFAD> [OPTIONEN]

Pflichtparameter:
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
  --allow-migrations          Erlaubt Update trotz neuer/geänderter `migrations/*.php`
                              (mit --ping-host werden Migrationen nach dem Swap direkt ausgeführt)
  --rollback <PREV-NAME>      Stellt `var/deploy-backups/<PREV-NAME>` per SFTP-rename wieder her
  --health-url <URL>          Prüft nach dem Swap per HTTPS (curl), ob die UI HTTP 200 liefert
  --simulate-remote-json <F>  Nur für lokale --dry-run-Tests: lokale JSON-Datei als simuliertes
                              `var/.deployed-release.json` gegen das neue Release prüfen

Datenbank-Wartung per SFTP-Einmal-Token + HTTPS (E-006, benötigt --ping-host):
  --db-status                 Zeigt Migrations-, Tabellen- und Setup-Status der Live-Datenbank
  --db-migrate                Führt alle ausstehenden Doctrine-Migrationen auf der Live-DB aus
  --db-reset                  Setzt eine UNVOLLSTÄNDIGE Erst-Setup-DB (ohne setup.completed_at) zurück
  --force-reset-db            Vollständiger DB-Reset auch bei abgeschlossener Instanz (erfordert
                              interaktive Bestätigung 'RESET' oder --yes-force-reset-db)
  --yes-force-reset-db        Bestätigt --force-reset-db ohne interaktive Rückfrage
  -h, --help                  Zeigt diese Hilfe an
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --host)
            [[ $# -ge 2 ]] || fail_deploy "Option $1 erwartet einen Hostnamen."
            SFTP_HOST="$2"
            shift 2
            ;;
        --user)
            [[ $# -ge 2 ]] || fail_deploy "Option $1 erwartet einen Benutzernamen."
            SFTP_USER="$2"
            shift 2
            ;;
        --port)
            [[ $# -ge 2 ]] || fail_deploy "Option $1 erwartet eine Portnummer."
            SFTP_PORT="$2"
            shift 2
            ;;
        --remote-dir)
            [[ $# -ge 2 ]] || fail_deploy "Option $1 erwartet einen Remote-Pfad."
            REMOTE_DIR="$2"
            shift 2
            ;;
        -i|--identity-file)
            [[ $# -ge 2 ]] || fail_deploy "Option $1 erwartet einen Key-Pfad."
            IDENTITY_FILE="$2"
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
        --initial)
            INITIAL_DEPLOY=1
            shift
            ;;
        --ui-host)
            [[ $# -ge 2 ]] || fail_deploy "Option $1 erwartet einen Hostnamen."
            UI_HOST="$2"
            shift 2
            ;;
        --ping-host)
            [[ $# -ge 2 ]] || fail_deploy "Option $1 erwartet einen Hostnamen."
            PING_HOST="$2"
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
            shift 2
            ;;
        --simulate-remote-json)
            [[ $# -ge 2 ]] || fail_deploy "Option $1 erwartet eine Datei."
            SIMULATE_DEPLOYED_JSON="$2"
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
# Parameter-Validierung (strikt gegen Pfad-/Argument-Injektion)
# ------------------------------------------------------------------------------
[[ -n "$SFTP_HOST" ]] || fail_deploy "Pflichtparameter --host fehlt."
[[ -n "$SFTP_USER" ]] || fail_deploy "Pflichtparameter --user fehlt."
[[ -n "$REMOTE_DIR" ]] || fail_deploy "Pflichtparameter --remote-dir fehlt."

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

DNS_REGEX='^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$'

if [[ -n "$UI_HOST" ]]; then
    if [[ "$INITIAL_DEPLOY" -ne 1 ]]; then
        fail_deploy "--ui-host ist nur zusammen mit --initial und --ping-host erlaubt."
    fi
    if [[ -z "$PING_HOST" ]]; then
        fail_deploy "--ui-host und --ping-host müssen gemeinsam angegeben werden."
    fi
    if [[ ! "$UI_HOST" =~ $DNS_REGEX ]]; then
        fail_deploy "Ungültiger --ui-host Hostname: '${UI_HOST}'"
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

for required_bin in php sftp; do
    if ! command -v "$required_bin" >/dev/null 2>&1; then
        fail_deploy "Benötigtes Werkzeug fehlt in PATH: ${required_bin}"
    fi
done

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

    php -r '
declare(strict_types=1);
$action     = $argv[1];
$forceReset = ($argv[2] === "1");
$rawToken   = $argv[3];
$outFile    = $argv[4];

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
' "$action" "$force_reset" "$raw_token" "$task_json_file"

    cat > "$upload_task_batch" <<EOF
cd ${REMOTE_DIR}
put ${task_json_file} var/.deploy-task.json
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
        -H "Authorization: Bearer ${raw_token}" \
        -H "Accept: application/json" \
        --max-time 60 \
        -o "$response_file" \
        -w '%{http_code}' \
        "$endpoint_url" > "${TMP_WORK_DIR}/http_code.txt"; then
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
# MODUS A: ROLLBACK (--rollback <prev-name>)
# ==============================================================================
if [[ -n "$ROLLBACK_NAME" ]]; then
    BACKUP_REL="var/deploy-backups/${ROLLBACK_NAME}"
    ROLLED_BACK_REL="var/deploy-backups/rolled-back-${TIMESTAMP_UTC}"
    ROLLBACK_BATCH="${TMP_WORK_DIR}/rollback.sftp"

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

    write_step "Rollback vorbereitet: ${BACKUP_REL} -> Live (${SFTP_USER}@${SFTP_HOST}:${REMOTE_DIR})"
    write_pass "Geschützt (unangetastet): config/bootstrap.php, config/.htpasswd, public/.htaccess, var/log/*"

    if [[ "$DRY_RUN" -eq 1 ]]; then
        write_warn "DRY-RUN aktiv – es werden KEINE Änderungen am Server ausgeführt."
        printf '\n--- Geplanter SFTP-Rollback-Batch ---\n'
        cat "$ROLLBACK_BATCH"
        printf -- '-------------------------------------\n'
        exit 0
    fi

    run_sftp_batch "$ROLLBACK_BATCH" || fail_deploy "SFTP-Rollback fehlgeschlagen."
    write_pass "Rollback auf '${ROLLBACK_NAME}' abgeschlossen. Vorheriger Stand gesichert in ${ROLLED_BACK_REL}."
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

    # 3. Initiales var/.deployed-release.json (mit Migrations-Hashes für alle künftigen Updates)
    NEW_DEPLOYED_JSON="${TMP_WORK_DIR}/deployed-release.json"
    php -r '
declare(strict_types=1);
$files = glob($argv[1] . "/*.php");
if ($files === false) { $files = []; }
sort($files, SORT_STRING);
$migrations = [];
foreach ($files as $file) { $migrations[basename($file)] = hash_file("sha256", $file); }
$meta = [
    "version"         => $argv[2],
    "git_commit"      => $argv[3],
    "deployed_at_utc" => $argv[4],
    "previous_backup" => null,
    "migrations"      => $migrations,
];
file_put_contents($argv[5], json_encode($meta, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR) . "\n");
' "${RELEASE_DIR}/migrations" "$DEPLOY_VERSION" "$DEPLOY_GIT_SHA" "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$NEW_DEPLOYED_JSON"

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
        printf '\n--- Initiales var/.deployed-release.json ---\n'
        cat "$NEW_DEPLOYED_JSON"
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

# 3. Lokale Migrations-Hashes berechnen & neues var/.deployed-release.json vorbereiten
STAGE_NAME="stage-${TIMESTAMP_UTC}-${DEPLOY_VERSION}"
PREV_NAME="prev-${TIMESTAMP_UTC}-${DEPLOY_VERSION}"
STAGE_REL="var/deploy-staging/${STAGE_NAME}"
PREV_REL="var/deploy-backups/${PREV_NAME}"
NEW_DEPLOYED_JSON="${TMP_WORK_DIR}/deployed-release.json"

php -r '
declare(strict_types=1);

$migDir = $argv[1];
$files = glob($migDir . "/*.php");
if ($files === false) {
    $files = [];
}
sort($files, SORT_STRING);
$migrations = [];
foreach ($files as $file) {
    $migrations[basename($file)] = hash_file("sha256", $file);
}

$meta = [
    "version"         => $argv[2],
    "git_commit"      => $argv[3],
    "deployed_at_utc" => $argv[4],
    "previous_backup" => $argv[5],
    "migrations"      => $migrations,
];

file_put_contents(
    $argv[6],
    json_encode($meta, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR) . "\n"
);
' "${PAYLOAD_DIR}/migrations" "$DEPLOY_VERSION" "$DEPLOY_GIT_SHA" "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$PREV_NAME" "$NEW_DEPLOYED_JSON"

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

# 6. SFTP-Upload- & Swap-Batch generieren
UPLOAD_BATCH="${TMP_WORK_DIR}/upload.sftp"
SWAP_BATCH="${TMP_WORK_DIR}/swap.sftp"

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
put -r ${PAYLOAD_DIR}/src
put -r ${PAYLOAD_DIR}/vendor
put -r ${PAYLOAD_DIR}/templates
put -r ${PAYLOAD_DIR}/resources
put -r ${PAYLOAD_DIR}/migrations
cd config
put -r ${PAYLOAD_DIR}/config/htaccess
put ${PAYLOAD_DIR}/config/routes.php routes.php
put ${PAYLOAD_DIR}/config/bootstrap.example.php bootstrap.example.php
cd ../public
put -r ${PAYLOAD_DIR}/public/assets
put ${PAYLOAD_DIR}/public/index.php index.php
cd ../bin
put ${PAYLOAD_DIR}/bin/doctrine doctrine
cd ../docs
put ${PAYLOAD_DIR}/docs/sbom.cdx.json sbom.cdx.json
cd ..
put ${PAYLOAD_DIR}/composer.json composer.json
put ${PAYLOAD_DIR}/composer.lock composer.lock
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
put ${NEW_DEPLOYED_JSON} var/.deployed-release.json
EOF

if [[ "$DRY_RUN" -eq 1 ]]; then
    write_warn "DRY-RUN aktiv – es werden KEINE Daten hochgeladen oder am Server verändert."
    printf '\n=== DRY-RUN Zusammenfassung ===\n'
    printf '  Ziel-Server     : %s@%s:%s\n' "$SFTP_USER" "$SFTP_HOST" "$SFTP_PORT"
    printf '  Remote-Ordner   : %s\n' "$REMOTE_DIR"
    printf '  Version         : %s (Commit: %s)\n' "$DEPLOY_VERSION" "$DEPLOY_GIT_SHA"
    printf '  Staging-Pfad    : %s\n' "$STAGE_REL"
    printf '  Rollback-Backup : %s\n' "$PREV_REL"
    printf '  Geschützt       : config/bootstrap.php, config/.htpasswd, public/.htaccess, var/log/*\n'
    printf '\n--- Geplanter Upload-Batch ---\n'
    cat "$UPLOAD_BATCH"
    printf '\n--- Geplanter Swap-Batch ---\n'
    cat "$SWAP_BATCH"
    printf '\n--- Neues var/.deployed-release.json ---\n'
    cat "$NEW_DEPLOYED_JSON"
    exit 0
fi

# 7. Upload ins Staging-Verzeichnis (Live-Site läuft währenddessen ungestört weiter)
write_step "Lade Update-Payload unterbrechungsfrei nach ${STAGE_REL} hoch..."
run_sftp_batch "$UPLOAD_BATCH" || fail_deploy "SFTP-Upload ins Staging-Verzeichnis fehlgeschlagen. Die laufende Produktionsinstanz wurde NICHT verändert!"
write_pass "Upload ins Staging-Verzeichnis abgeschlossen."

# 8. Schneller Verzeichnis-Swap + Cache-Invalidierung
write_step "Führe atomaren Verzeichnis-Swap & Cache-Invalidierung aus..."
run_sftp_batch "$SWAP_BATCH" || fail_deploy "SFTP-Swap fehlgeschlagen! Prüfe den Zustand und nutze ggf. --rollback ${PREV_NAME}."
write_pass "Produktions-Update auf '${DEPLOY_VERSION}' erfolgreich live geschaltet!"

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
