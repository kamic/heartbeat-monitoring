#!/usr/bin/env bash
# ==============================================================================
# Heartbeat Monitoring – Lokaler .hbbak-Backup-Integritäts- & Restore-Test (E-016)
# ==============================================================================
# Testet eine verschlüsselte `.hbbak`-Backup-Datei lokal gegen eine isolierte
# temporäre SQLite-Datenbank mit echten Doctrine-Migrationen & RestoreService,
# ohne `config/bootstrap.php` oder `var/dev.sqlite` anzutasten.
#
# Aufruf in WSL / Linux:
#   ./scripts/verify-backup.sh /pfad/zum/heartbeat-backup.hbbak
#   ./scripts/verify-backup.sh /pfad/zum/heartbeat-backup.hbbak --serve
#   ./scripts/verify-backup.sh /pfad/zum/heartbeat-backup.hbbak --serve --port 8081
#
# Aufruf direkt aus Windows PowerShell:
#   wsl ./scripts/verify-backup.sh "C:\Users\mkain\Downloads\heartbeat-backup.hbbak"
#   wsl ./scripts/verify-backup.sh "C:\Users\mkain\Downloads\heartbeat-backup.hbbak" --serve
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

BACKUP_FILE=""
SERVE=0
HOST="127.0.0.1"
PORT="8081"
JSON_OUTPUT=0

COLOR_CYAN='\033[0;36m'
COLOR_GREEN='\033[0;32m'
COLOR_YELLOW='\033[1;33m'
COLOR_RED='\033[0;31m'
COLOR_RESET='\033[0m'

log_step() { printf '%b==> %s%b\n' "$COLOR_CYAN" "$1" "$COLOR_RESET"; }
log_ok()   { printf '    %b[OK] %s%b\n' "$COLOR_GREEN" "$1" "$COLOR_RESET"; }
log_warn() { printf '    %b[WARN] %s%b\n' "$COLOR_YELLOW" "$1" "$COLOR_RESET"; }
log_err()  { printf '    %b[FEHLER] %s%b\n' "$COLOR_RED" "$1" "$COLOR_RESET" >&2; }

show_help() {
    cat <<'EOF'
Verwendung: ./scripts/verify-backup.sh <DATEI.hbbak> [OPTIONEN]

Prüft eine `.hbbak`-Backup-Datei lokal gegen eine isolierte temporäre SQLite-DB
(Entschlüsselung, Migrationen, RestoreService, FK-/Integritätsprüfung, Secrets).
Die Passphrase wird verdeckt abgefragt (ASVS V13.3.1 – kein Klartext-Passwort-Parameter).

Optionen:
  --serve             Startet nach erfolgreichem Test einen isolierten lokalen
                      PHP-Dev-Server mit der wiederhergestellten DB zum Durchklicken
  --port <PORT>       TCP-Port für --serve (Standard: 8081)
  --host <HOST>       Bind-Adresse für --serve (Standard: 127.0.0.1)
  --json              Gibt das Prüfergebnis maschinenlesbar als JSON aus
  -h, --help          Zeigt diese Hilfe an
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --serve)
            SERVE=1
            shift
            ;;
        --port)
            if [[ $# -lt 2 ]] || ! [[ "$2" =~ ^[0-9]+$ ]] || (( "$2" < 1024 || "$2" > 65535 )); then
                log_err "Option --port erwartet eine Portnummer zwischen 1024 und 65535."
                exit 1
            fi
            PORT="$2"
            shift 2
            ;;
        --host)
            if [[ $# -lt 2 ]] || [[ ! "$2" =~ ^[A-Za-z0-9._-]+$ ]]; then
                log_err "Option --host erwartet eine gültige Bind-Adresse (z. B. 127.0.0.1)."
                exit 1
            fi
            HOST="$2"
            shift 2
            ;;
        --json)
            JSON_OUTPUT=1
            shift
            ;;
        -h|--help)
            show_help
            exit 0
            ;;
        -*)
            log_err "Unbekannte Option: $1 (Hilfe mit --help)"
            exit 1
            ;;
        *)
            if [[ -n "$BACKUP_FILE" ]]; then
                log_err "Es darf nur eine Backup-Datei angegeben werden."
                exit 1
            fi
            BACKUP_FILE="$1"
            shift
            ;;
    esac
done

if [[ -z "$BACKUP_FILE" ]]; then
    log_err "Bitte eine .hbbak-Datei angeben (Hilfe mit --help)."
    exit 1
fi

if [[ "$SERVE" -eq 1 && "$JSON_OUTPUT" -eq 1 ]]; then
    log_err "--serve und --json können nicht kombiniert werden."
    exit 1
fi

# Windows-Pfade (z. B. C:\Users\...) unter WSL automatisch konvertieren
if [[ "$BACKUP_FILE" =~ ^[A-Za-z]:\\ ]] && command -v wslpath >/dev/null 2>&1; then
    BACKUP_FILE="$(wslpath -u "$BACKUP_FILE")"
fi

if [[ ! -f "$BACKUP_FILE" || ! -r "$BACKUP_FILE" ]]; then
    log_err "Backup-Datei nicht gefunden oder nicht lesbar: ${BACKUP_FILE}"
    exit 1
fi

if ! command -v php >/dev/null 2>&1; then
    log_err "PHP wurde in PATH nicht gefunden."
    exit 1
fi

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/hm-verify-XXXXXX")"
chmod 700 "$TMP_DIR"

cleanup() {
    if [[ -n "${TMP_DIR:-}" && -d "$TMP_DIR" ]]; then
        rm -rf "$TMP_DIR"
    fi
}
trap cleanup EXIT

PASS_VALUE=""
if [[ -t 0 ]]; then
    printf 'Backup-Passphrase eingeben (verdeckt): ' >&2
    read -r -s PASS_VALUE
    printf '\n' >&2
else
    IFS= read -r PASS_VALUE || true
fi

if [[ -z "$PASS_VALUE" ]]; then
    log_err "Backup-Passphrase darf nicht leer sein."
    exit 2
fi

MASTER_KEY_HEX="$(php -r 'echo bin2hex(random_bytes(32));')"
SQLITE_PATH="${TMP_DIR}/verify.sqlite"

PHP_ARGS=("${ROOT_DIR}/tools/verify-backup.php" "$BACKUP_FILE" "$SQLITE_PATH" "$MASTER_KEY_HEX")
if [[ "$JSON_OUTPUT" -eq 1 ]]; then
    PHP_ARGS+=(--json)
else
    log_step "Prüfe Backup lokal gegen isolierte SQLite-DB (${BACKUP_FILE})"
fi

set +e
printf '%s\n' "$PASS_VALUE" | php "${PHP_ARGS[@]}"
VERIFY_EXIT=$?
set -e

# Passphrase sofort aus Speicher/Variable entfernen
PASS_VALUE=""

if [[ "$VERIFY_EXIT" -ne 0 ]]; then
    if [[ "$JSON_OUTPUT" -ne 1 ]]; then
        log_err "Backup-Prüfung fehlgeschlagen (Exit-Code ${VERIFY_EXIT})."
    fi
    exit "$VERIFY_EXIT"
fi

if [[ "$JSON_OUTPUT" -eq 1 ]]; then
    exit 0
fi

log_ok "Backup erfolgreich entschlüsselt, migriert, wiederhergestellt und verifiziert!"

if [[ "$SERVE" -eq 1 ]]; then
    TMP_BOOTSTRAP="${TMP_DIR}/bootstrap.php"
    php -r '
declare(strict_types=1);
$cfg = [
    "environment" => "development",
    "debug" => false,
    "app_master_key" => $argv[1],
    "hosts" => [
        "ui_host" => $argv[2] . ":" . $argv[3],
        "ping_host" => $argv[2] . ":" . $argv[3],
        "single_host_mode" => true,
        "require_https" => false,
    ],
    "database" => [
        "driver" => "pdo_sqlite",
        "path" => $argv[4],
    ],
    "paths" => [
        "root" => $argv[5],
        "cache" => $argv[6] . "/cache",
        "logs" => $argv[6] . "/logs",
    ],
];
file_put_contents($argv[7], "<?php\n\ndeclare(strict_types=1);\n\nreturn " . var_export($cfg, true) . ";\n");
chmod($argv[7], 0600);
' "$MASTER_KEY_HEX" "$HOST" "$PORT" "$SQLITE_PATH" "$ROOT_DIR" "$TMP_DIR" "$TMP_BOOTSTRAP"

    log_step "Starte isolierten lokalen Test-Server mit der wiederhergestellten Backup-DB ..."
    printf '    URL     : http://%s:%s/login\n' "$HOST" "$PORT"
    printf '    Hinweis : Original-Dateien (config/bootstrap.php & var/dev.sqlite) bleiben unberührt.\n'
    printf '              Beenden mit Ctrl+C löscht die temporäre Test-DB automatisch.\n\n'
    HM_VERIFY_BOOTSTRAP_FILE="$TMP_BOOTSTRAP" php -S "${HOST}:${PORT}" -t "${ROOT_DIR}/public" "${ROOT_DIR}/tools/verify-backup-router.php"
fi
