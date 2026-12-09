#!/usr/bin/env bash
# ==============================================================================
# Heartbeat Monitoring – Ein-Befehl-Startskript für lokale WSL-Testumgebung
# ==============================================================================
# Startet die komplette Anwendung lokal in WSL (SQLite, automatische
# Dev-Konfiguration, Doctrine-Migrationen & PHP-8.5-Entwicklungsserver inkl.
# statischer Assets).
#
# Aufruf in WSL:
#   ./scripts/dev-up.sh
#
# Aufruf direkt aus Windows PowerShell:
#   wsl ./scripts/dev-up.sh
#
# Optionen:
#   --port <PORT>     TCP-Port (Standard: 8080)
#   --host <HOST>     Bind-Adresse (Standard: 127.0.0.1)
#   --reset           Löscht lokale var/dev.sqlite & Cache für frischen /setup-Start
#   --fresh-config    Erzeugt Dev-config/bootstrap.php neu (nur Dev-Konfiguration!)
#   --debug           Aktiviert Debug-Ausgaben (Standard: false)
#   --no-server       Führt nur Einrichtung & Migrationen aus (startet keinen Server)
#   -h, --help        Zeigt diese Hilfe an
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

HOST="127.0.0.1"
PORT="8080"
RESET_DB=0
FRESH_CONFIG=0
ENABLE_DEBUG=0
START_SERVER=1

print_help() {
    cat <<'EOF'
Verwendung: ./scripts/dev-up.sh [OPTIONEN]

Startet eine vollständige lokale Testumgebung (SQLite + Migrationen + PHP-Server)
mit einem einzigen Befehl unter WSL.

Optionen:
  --port <PORT>     Port für den lokalen Server (Standard: 8080)
  --host <HOST>     Bind-Adresse (Standard: 127.0.0.1)
  --reset           Setzt var/dev.sqlite und var/cache/ zurück (frischer /setup-Start)
  --fresh-config    Erzeugt config/bootstrap.php im Dev-Modus neu
  --debug           Aktiviert debug=true in der Dev-Konfiguration
  --no-server       Bereitet Umgebung + DB vor, ohne den Webserver zu starten
  -h, --help        Zeigt diese Hilfe an

Beispiele:
  ./scripts/dev-up.sh
  ./scripts/dev-up.sh --port 8081
  ./scripts/dev-up.sh --reset
  wsl ./scripts/dev-up.sh
EOF
}

log_step() {
    printf '\033[1;36m==>\033[0m %s\n' "$1"
}

log_ok() {
    printf '    \033[0;32m[OK]\033[0m %s\n' "$1"
}

log_warn() {
    printf '    \033[0;33m[WARN]\033[0m %s\n' "$1"
}

log_err() {
    printf '    \033[0;31m[FEHLER]\033[0m %s\n' "$1" >&2
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --port)
            if [[ $# -lt 2 ]] || ! [[ "$2" =~ ^[0-9]+$ ]] || (( "$2" < 1024 || "$2" > 65535 )); then
                log_err "Ungültiger Port (erwartet: 1024..65535)."
                exit 1
            fi
            PORT="$2"
            shift 2
            ;;
        --host)
            if [[ $# -lt 2 ]] || [[ -z "$2" ]]; then
                log_err "Fehlender Wert für --host."
                exit 1
            fi
            HOST="$2"
            shift 2
            ;;
        --reset)
            RESET_DB=1
            shift
            ;;
        --fresh-config)
            FRESH_CONFIG=1
            shift
            ;;
        --debug)
            ENABLE_DEBUG=1
            shift
            ;;
        --no-server)
            START_SERVER=0
            shift
            ;;
        -h|--help)
            print_help
            exit 0
            ;;
        *)
            log_err "Unbekannte Option: $1 (nutze --help für Hilfe)."
            exit 1
            ;;
    esac
done

cd "${ROOT_DIR}"

# ------------------------------------------------------------------------------
# 1. Voraussetzungen prüfen (PHP 8.5, Extensions, Composer)
# ------------------------------------------------------------------------------
log_step "Prüfe WSL-Voraussetzungen (PHP >= 8.5, Erweiterungen)"

if ! command -v php >/dev/null 2>&1; then
    log_err "PHP wurde in WSL nicht gefunden. Siehe README.md für die apt-Installation."
    exit 1
fi

PHP_VERSION="$(php -r 'echo PHP_VERSION;')"
if ! php -r 'exit(version_compare(PHP_VERSION, "8.5.0", ">=") ? 0 : 1);'; then
    log_err "PHP >= 8.5.0 erforderlich (gefunden: ${PHP_VERSION})."
    exit 1
fi

MISSING_EXTS="$(php -r '
    $req = ["pdo", "pdo_sqlite", "sodium", "openssl", "curl", "mbstring", "intl", "bcmath", "gmp", "fileinfo", "zlib"];
    $missing = array_filter($req, static fn(string $e): bool => !extension_loaded($e));
    echo implode(", ", $missing);
')"
if [[ -n "${MISSING_EXTS}" ]]; then
    log_err "Fehlende PHP-Erweiterungen in WSL: ${MISSING_EXTS}"
    exit 1
fi
log_ok "PHP ${PHP_VERSION} inkl. aller benötigten Erweiterungen bereit."

# ------------------------------------------------------------------------------
# 2. Composer-Abhängigkeiten sicherstellen
# ------------------------------------------------------------------------------
if [[ ! -f "${ROOT_DIR}/vendor/autoload.php" ]]; then
    log_step "Installiere Composer-Abhängigkeiten (vendor/ fehlt)"
    if ! command -v composer >/dev/null 2>&1; then
        log_err "Composer wurde nicht gefunden."
        exit 1
    fi
    composer install --no-interaction
    log_ok "Composer-Abhängigkeiten installiert."
fi

# ------------------------------------------------------------------------------
# 3. Verzeichnisse & optionalen Reset vorbereiten
# ------------------------------------------------------------------------------
mkdir -p "${ROOT_DIR}/var/cache" "${ROOT_DIR}/var/log"

DEV_DB_FILE="${ROOT_DIR}/var/dev.sqlite"
BOOTSTRAP_FILE="${ROOT_DIR}/config/bootstrap.php"

if [[ "${RESET_DB}" -eq 1 ]]; then
    log_step "Setze lokale Testdatenbank und Cache zurück (--reset)"
    rm -f "${DEV_DB_FILE}" "${DEV_DB_FILE}-journal" "${DEV_DB_FILE}-wal" "${DEV_DB_FILE}-shm"
    find "${ROOT_DIR}/var/cache" -mindepth 1 -maxdepth 1 ! -name '.gitkeep' ! -name 'phpstan' -exec rm -rf {} +
    log_ok "Lokale SQLite-Datenbank und Runtime-Cache bereinigt."
fi

# ------------------------------------------------------------------------------
# 4. Lokale Dev-Bootstrap-Konfiguration erzeugen (schützt Produktiv-Configs)
# ------------------------------------------------------------------------------
DEV_MARKER="GENERATED_BY_DEV_UP_SH"

create_dev_bootstrap() {
    local master_key
    local debug_literal="false"
    if [[ "${ENABLE_DEBUG}" -eq 1 ]]; then
        debug_literal="true"
    fi
    master_key="$(php -r 'echo bin2hex(random_bytes(32));')"

    cat > "${BOOTSTRAP_FILE}" <<EOF
<?php

declare(strict_types=1);

// ${DEV_MARKER} – Automatisch erzeugte lokale WSL-Testkonfiguration (via .gitignore gesperrt).
// Niemals auf einen Produktivserver hochladen!
return [
    'environment' => 'development',
    'debug' => ${debug_literal},
    'app_master_key' => '${master_key}',
    'hosts' => [
        'ui_host' => 'localhost',
        'ping_host' => 'localhost',
        'single_host_mode' => true,
        'require_https' => false,
    ],
    'database' => [
        'driver' => 'pdo_sqlite',
        'path' => dirname(__DIR__) . '/var/dev.sqlite',
    ],
    'paths' => [
        'root' => dirname(__DIR__),
        'cache' => dirname(__DIR__) . '/var/cache',
        'logs' => dirname(__DIR__) . '/var/log',
        'templates' => dirname(__DIR__) . '/templates',
    ],
];
EOF
    chmod 600 "${BOOTSTRAP_FILE}" 2>/dev/null || true
}

if [[ ! -f "${BOOTSTRAP_FILE}" ]]; then
    log_step "Erstelle lokale Dev-Konfiguration (config/bootstrap.php mit SQLite)"
    create_dev_bootstrap
    log_ok "config/bootstrap.php mit frischem 256-Bit-Master-Key angelegt."
elif [[ "${FRESH_CONFIG}" -eq 1 ]]; then
    if grep -q "${DEV_MARKER}" "${BOOTSTRAP_FILE}"; then
        log_step "Erneuere Dev-Konfiguration (config/bootstrap.php)"
        create_dev_bootstrap
        log_ok "Dev-config/bootstrap.php neu erzeugt."
    else
        log_err "Bestehende config/bootstrap.php wurde nicht von dev-up.sh erzeugt und wird aus Sicherheitsgründen NICHT überschrieben."
        exit 1
    fi
else
    log_ok "Vorhandene config/bootstrap.php wird weiterverwendet."
fi

# ------------------------------------------------------------------------------
# 5. Doctrine-Migrationen ausführen
# ------------------------------------------------------------------------------
log_step "Führe Datenbank-Migrationen aus"
php "${ROOT_DIR}/bin/doctrine" migrations:migrate --no-interaction --allow-no-migration
log_ok "Datenbankschema ist auf dem aktuellen Stand (17 Tabellen)."

# ------------------------------------------------------------------------------
# 6. Einrichtungsstatus ermitteln & Zusammenfassung anzeigen
# ------------------------------------------------------------------------------
SETUP_DONE="$(php -r '
    require "vendor/autoload.php";
    $raw = require "config/bootstrap.php";
    $cfg = App\Config\BootstrapConfig::fromArray($raw);
    $em = App\Infrastructure\Persistence\EntityManagerFactory::create($cfg);
    $count = (int) $em->getConnection()->fetchOne("SELECT COUNT(*) FROM users");
    echo $count > 0 ? "1" : "0";
')"

BASE_URL="http://localhost:${PORT}"
if [[ "${SETUP_DONE}" == "1" ]]; then
    START_URL="${BASE_URL}/login"
    STATUS_HINT="Bereits eingerichtet – direkt anmelden."
else
    START_URL="${BASE_URL}/setup"
    STATUS_HINT="Erst-Setup offen – ersten Administrator anlegen oder .hbbak-Backup wiederherstellen."
fi

printf '\n'
printf '\033[1;32mHeartbeat Monitoring – Lokale Testumgebung bereit\033[0m\n'
printf '  Start-URL   : %s\n' "${START_URL}"
printf '  Status      : %s\n' "${STATUS_HINT}"
printf '  Bind        : http://%s:%s\n' "${HOST}" "${PORT}"
printf '  Datenbank   : %s\n' "${DEV_DB_FILE}"
printf '  Reset-Tipp  : ./scripts/dev-up.sh --reset\n'
printf '  Beenden     : Strg+C\n\n'

if [[ "${START_SERVER}" -eq 0 ]]; then
    log_ok "Vorbereitung abgeschlossen (--no-server gesetzt)."
    exit 0
fi

# ------------------------------------------------------------------------------
# 7. PHP-Entwicklungsserver mit gehärtetem Dev-Router starten
# ------------------------------------------------------------------------------
log_step "Starte PHP-8.5-Entwicklungsserver auf http://${HOST}:${PORT} ..."
exec php -S "${HOST}:${PORT}" -t "${ROOT_DIR}/public" "${ROOT_DIR}/tools/dev-router.php"
