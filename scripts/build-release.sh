#!/usr/bin/env bash
# ==============================================================================
# Heartbeat Monitoring – Gehärtetes World4You-Release-Build-Skript (WSL / Linux)
# ==============================================================================
# Erstellt gemäß OWASP ASVS 5.0.0 (V13.4.1, V13.4.2, V15.2.3) ein sauberes,
# SFTP-fertiges Produktions-Release-Paket auf Basis einer strikten Allowlist:
#   - Ermittelt die Version automatisch aus dem aktuellen lokalen Git-Tag
#     (exakter Tag auf HEAD -> git describe --tags -> YYYYMMDD-HHMMSS-<sha>),
#     überschreibbar per --version / -v.
#   - Führt optional vorab `composer check` (--with-checks) und standardmäßig
#     `composer audit --no-dev --abandoned=report` aus.
#   - Baut isoliert im schnellen Linux-`/tmp` (ohne das lokale `vendor/` des
#     Entwicklers zu verändern) mit `composer install --no-dev
#     --optimize-autoloader --classmap-authoritative`.
#   - Führt ein strenges Post-Build-Sicherheitsaudit durch (0 Dev-, Test-,
#     Git-, Cache-, Log- oder Secret-Dateien; alle Pflicht-`.htaccess`-Dateien
#     und produktionssichere Defaults vorhanden).
#   - Verpackt das Paket als POSIX-kompatibles `.zip` (Forward-Slashes) inkl.
#     `.sha256`, `.manifest.json` und (standardmäßig) entpacktem SFTP-Ordne
#     im Zielverzeichnis (--output / -o, unterstützt WSL- und Windows-Pfade).
#
# Aufruf in WSL / Linux:
#   ./scripts/build-release.sh
#   ./scripts/build-release.sh --output /mnt/c/Users/NAME/Desktop/Releases
#   ./scripts/build-release.sh --output 'C:\Users\NAME\Desktop\Releases' --zip-only
#   ./scripts/build-release.sh --version v1.0.0 --with-checks
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

VERSION=""
OUTPUT_ROOT=""
ZIP_ONLY=0
WITH_CHECKS=0
SKIP_AUDIT=0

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

fail_build() {
    printf '    %b[FEHLER] %s%b\n' "$COLOR_RED" "$1" "$COLOR_RESET" >&2
    exit 1
}

show_help() {
    cat <<'EOF'
Verwendung: ./scripts/build-release.sh [OPTIONEN]

Optionen:
  -v, --version <VER>   Release-Version (Regex: ^[A-Za-z0-9._-]{1,64}$).
                        Standard: aktueller lokaler Git-Tag auf HEAD,
                        sonst `git describe --tags`, sonst YYYYMMDD-HHMMSS-<sha>.
  -o, --output <DIR>    Zielordner für die Build-Artefakte (Standard: <RepoRoot>/dist).
                        Akzeptiert WSL-Pfade (/mnt/c/...) und Windows-Pfade (C:\...).
      --zip-only        Legt im Zielordner nur .zip, .zip.sha256 und .manifest.json ab
                        (ohne entpackten SFTP-Ordner; besonders schnell auf /mnt/c/).
      --with-checks     Führt vor dem Build `composer check` (PHPStan + PHPUnit) aus.
      --skip-audit      Überspringt `composer audit --no-dev --abandoned=report`
                        (nur für Offline-Notfalltests).
  -h, --help            Zeigt diese Hilfe an.

Beispiele:
  ./scripts/build-release.sh
  ./scripts/build-release.sh --output /mnt/c/Users/mkain/Desktop/Releases
  ./scripts/build-release.sh --output 'C:\Users\mkain\Desktop\Releases' --zip-only
  ./scripts/build-release.sh --version v1.0.0 --with-checks
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        -v|--version)
            [[ $# -ge 2 ]] || fail_build "Option $1 erwartet einen Wert."
            VERSION="$2"
            shift 2
            ;;
        --version=*)
            VERSION="${1#*=}"
            shift
            ;;
        -o|--output)
            [[ $# -ge 2 ]] || fail_build "Option $1 erwartet einen Pfad."
            OUTPUT_ROOT="$2"
            shift 2
            ;;
        --output=*)
            OUTPUT_ROOT="${1#*=}"
            shift
            ;;
        --zip-only)
            ZIP_ONLY=1
            shift
            ;;
        --with-checks)
            WITH_CHECKS=1
            shift
            ;;
        --skip-audit)
            SKIP_AUDIT=1
            shift
            ;;
        -h|--help)
            show_help
            exit 0
            ;;
        *)
            fail_build "Unbekannte Option: $1 (Hilfe mit --help)"
            ;;
    esac
done

# ------------------------------------------------------------------------------
# Voraussetzungen prüfen
# ------------------------------------------------------------------------------
for required_bin in php composer sha256sum; do
    if ! command -v "$required_bin" >/dev/null 2>&1; then
        fail_build "Benötigtes Werkzeug fehlt in PATH: ${required_bin}"
    fi
done

if ! php -r 'exit(extension_loaded("zip") ? 0 : 1);'; then
    fail_build "PHP-Erweiterung 'zip' (ZipArchive) fehlt. Bitte php-zip installieren."
fi

# ------------------------------------------------------------------------------
# Git-SHA & automatische Versionsauflösung (lokaler Git-Tag -> describe -> Fallback)
# ------------------------------------------------------------------------------
GIT_SHA="nogit"
if command -v git >/dev/null 2>&1; then
    if sha_out="$(git -C "$REPO_ROOT" rev-parse --short=7 HEAD 2>/dev/null)" && [[ -n "$sha_out" ]]; then
        GIT_SHA="$sha_out"
    fi
fi

TIMESTAMP_UTC="$(date -u '+%Y%m%d-%H%M%S')"
VERSION_SOURCE="cli"

if [[ -z "$VERSION" ]]; then
    if command -v git >/dev/null 2>&1; then
        if exact_tag="$(git -C "$REPO_ROOT" describe --tags --exact-match HEAD 2>/dev/null)" && [[ -n "$exact_tag" ]]; then
            VERSION="$exact_tag"
            VERSION_SOURCE="git-tag-exact"
        elif desc_tag="$(git -C "$REPO_ROOT" describe --tags 2>/dev/null)" && [[ -n "$desc_tag" ]]; then
            VERSION="$desc_tag"
            VERSION_SOURCE="git-describe"
        else
            VERSION="${TIMESTAMP_UTC}-${GIT_SHA}"
            VERSION_SOURCE="timestamp-sha"
        fi
    else
        VERSION="${TIMESTAMP_UTC}-${GIT_SHA}"
        VERSION_SOURCE="timestamp-sha"
    fi
fi

if [[ ! "$VERSION" =~ ^[A-Za-z0-9._-]{1,64}$ ]]; then
    fail_build "Ungültige Versionsbezeichnung '${VERSION}' (erlaubt: ^[A-Za-z0-9._-]{1,64}$). Bitte per --version überschreiben."
fi

# ------------------------------------------------------------------------------
# Zielordner auflösen (WSL-Pfad oder Windows-Pfad via wslpath)
# ------------------------------------------------------------------------------
if [[ -z "$OUTPUT_ROOT" ]]; then
    OUTPUT_ROOT="${REPO_ROOT}/dist"
else
    if [[ "$OUTPUT_ROOT" =~ ^[A-Za-z]:[\\/] || "$OUTPUT_ROOT" =~ ^\\\\ ]]; then
        if ! command -v wslpath >/dev/null 2>&1; then
            fail_build "Windows-Pfad angegeben ('${OUTPUT_ROOT}'), aber 'wslpath' ist nicht verfügbar."
        fi
        OUTPUT_ROOT="$(wslpath -u "$OUTPUT_ROOT")" || fail_build "Konnte Windows-Pfad nicht konvertieren: ${OUTPUT_ROOT}"
    fi
fi

mkdir -p "$OUTPUT_ROOT"
OUTPUT_ROOT="$(cd "$OUTPUT_ROOT" && pwd)"

RELEASE_NAME="heartbeat-monitoring-${VERSION}"
TARGET_STAGING_DIR="${OUTPUT_ROOT}/${RELEASE_NAME}"
TARGET_ZIP_PATH="${OUTPUT_ROOT}/${RELEASE_NAME}.zip"
TARGET_SHA256_PATH="${OUTPUT_ROOT}/${RELEASE_NAME}.zip.sha256"
TARGET_MANIFEST_PATH="${OUTPUT_ROOT}/${RELEASE_NAME}.manifest.json"

# Isoliertes Staging im schnellen Linux-/tmp (wird bei Beendigung zuverlässig gelöscht)
TMP_WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/hm-release-XXXXXX")"
cleanup() {
    if [[ -n "${TMP_WORK_DIR:-}" && -d "$TMP_WORK_DIR" ]]; then
        rm -rf "$TMP_WORK_DIR"
    fi
}
trap cleanup EXIT

STAGING_DIR="${TMP_WORK_DIR}/${RELEASE_NAME}"
TMP_ZIP_PATH="${TMP_WORK_DIR}/${RELEASE_NAME}.zip"
mkdir -p "$STAGING_DIR"

write_step "Starte World4You-Release-Build '${RELEASE_NAME}' (Version-Quelle: ${VERSION_SOURCE}, Ziel: ${OUTPUT_ROOT})"

# ------------------------------------------------------------------------------
# 0. Optionale Qualitätsprüfungen (PHPStan + PHPUnit)
# ------------------------------------------------------------------------------
if [[ "$WITH_CHECKS" -eq 1 ]]; then
    write_step 'Führe Qualitätsprüfungen aus (`composer check`: PHPStan + PHPUnit)'
    composer --working-dir="$REPO_ROOT" check
    write_pass 'composer check erfolgreich bestanden.'
fi

# ------------------------------------------------------------------------------
# 1. Abhängigkeits-Sicherheitsprüfung vor dem Build (ASVS V15.2.3)
# ------------------------------------------------------------------------------
if [[ "$SKIP_AUDIT" -eq 0 ]]; then
    write_step 'Prüfe Produktionsabhängigkeiten aus composer.lock mit `composer audit --no-dev --abandoned=report --locked`'
    composer --working-dir="$REPO_ROOT" audit --no-dev --abandoned=report --locked --format=plain
    write_pass 'Keine bekannten Sicherheitslücken oder verwaisten Produktionspakete.'
else
    write_warn 'composer audit wurde per --skip-audit übersprungen (nicht für Produktiv-Releases empfohlen).'
fi

# ------------------------------------------------------------------------------
# 2. Strikte Produktions-Allowlist kopieren (ASVS V13.4.1 / V13.4.2)
# ------------------------------------------------------------------------------
write_step 'Kopiere ausschließlich freigegebene Produktionsdateien (Allowlist) ins Linux-Staging'

ALLOWED_FILES=(
    'bin/doctrine'
    'composer.json'
    'composer.lock'
    'config/.htaccess'
    'config/bootstrap.example.php'
    'config/routes.php'
    'docs/sbom.cdx.json'
    'var/.htaccess'
)

for rel_file in "${ALLOWED_FILES[@]}"; do
    src_file="${REPO_ROOT}/${rel_file}"
    [[ -f "$src_file" ]] || fail_build "Pflichtdatei fehlt im Repository: ${rel_file}"
    dst_file="${STAGING_DIR}/${rel_file}"
    mkdir -p "$(dirname "$dst_file")"
    cp -p "$src_file" "$dst_file"
done

ALLOWED_DIRS=(
    'config/htaccess'
    'migrations'
    'public'
    'resources'
    'src'
    'templates'
)

for rel_dir in "${ALLOWED_DIRS[@]}"; do
    src_dir="${REPO_ROOT}/${rel_dir}"
    [[ -d "$src_dir" ]] || fail_build "Pflichtverzeichnis fehlt im Repository: ${rel_dir}"
    dst_dir="${STAGING_DIR}/${rel_dir}"
    mkdir -p "$dst_dir"
    cp -a "${src_dir}/." "$dst_dir/"
done

# Leere, beschreibbare Laufzeit-Verzeichnisse für SFTP-Upload vorbereiten (ohne lokale Dev-Daten)
for runtime_dir in 'var/cache' 'var/log'; do
    mkdir -p "${STAGING_DIR}/${runtime_dir}"
    : > "${STAGING_DIR}/${runtime_dir}/.gitkeep"
done

write_pass 'Alle freigegebenen Produktionsdateien kopiert.'

# ------------------------------------------------------------------------------
# 3. Produktions-Abhängigkeiten isoliert im Staging-Verzeichnis installieren
# ------------------------------------------------------------------------------
write_step 'Installiere Composer-Produktionsabhängigkeiten (--no-dev --optimize-autoloader --classmap-authoritative)'
composer --working-dir="$STAGING_DIR" install \
    --no-dev \
    --no-interaction \
    --prefer-dist \
    --optimize-autoloader \
    --classmap-authoritative
write_pass 'Produktions-Vendor-Verzeichnis erfolgreich erstellt.'

# ------------------------------------------------------------------------------
# 3b. Überflüssige CI-/VCS-/Dev-Metadaten einzelner Drittanbieter in vendor/ bereinigen
# ------------------------------------------------------------------------------
write_step 'Bereinige optionale Drittanbieter-CI-/Dev-Metadaten in vendor/ (.github, .phpstan, .git)'
PRUNED_DIRS=0
if [[ -d "${STAGING_DIR}/vendor" ]]; then
    while IFS= read -r -d '' meta_dir; do
        if [[ -d "$meta_dir" ]]; then
            rm -rf "$meta_dir"
            PRUNED_DIRS=$((PRUNED_DIRS + 1))
        fi
    done < <(find "${STAGING_DIR}/vendor" -depth -type d \( -name '.git' -o -name '.github' -o -name '.phpstan' -o -name '.idea' -o -name '.vscode' \) -print0)
fi
write_pass "${PRUNED_DIRS} überflüssige Metadaten-Verzeichnisse aus vendor/ entfernt."

# ------------------------------------------------------------------------------
# 4. Strenges Post-Build-Sicherheitsaudit (ASVS V13.4.1, V13.4.2, V15.2.3)
# ------------------------------------------------------------------------------
write_step 'Führe Post-Build-Sicherheitsaudit auf Staging-Verzeichnis aus'

AUDIT_STATS="$(php -r '
declare(strict_types=1);

$stagingDir = realpath($argv[1]);
if ($stagingDir === false || !is_dir($stagingDir)) {
    fwrite(STDERR, "Staging-Verzeichnis nicht gefunden.\n");
    exit(1);
}

$forbiddenSegments = [
    ".git", ".github", ".svn", ".hg", ".agents",
    ".idea", ".vscode", ".phpstan", "node_modules",
];
$forbiddenTopLevel = [
    "tests", "scripts", "tools", "dist", ".gitignore",
    ".phpunit.result.cache", ".php-cs-fixer.cache",
    "phpstan.neon", "phpunit.xml", "composer.phar", "README.md",
];
$forbiddenRelativePaths = [
    "config/bootstrap.php",
    "bin/generate-sbom",
    "vendor/phpunit",
    "vendor/phpstan/phpstan",
    "vendor/phpstan/phpstan-strict-rules",
    "vendor/sebastian",
    "vendor/phar-io",
    "vendor/myclabs",
];
$forbiddenFileNames = [
    ".env", ".env.local", ".env.production", ".env.development",
    ".htpasswd", "config.local.php", "Thumbs.db", "ehthumbs.db",
    "Desktop.ini", ".DS_Store", "error_log", "php_errors.log",
];
$forbiddenExtensions = [
    ".htpasswd", ".sqlite", ".sqlite3", ".sql", ".dump",
    ".log", ".pem", ".key", ".hbbak", ".bak", ".phar",
];

$violations = [];
$fileCount = 0;

$iterator = new RecursiveIteratorIterator(
    new RecursiveDirectoryIterator($stagingDir, FilesystemIterator::SKIP_DOTS),
    RecursiveIteratorIterator::SELF_FIRST
);

$baseLen = strlen($stagingDir) + 1;
foreach ($iterator as $item) {
    /** @var SplFileInfo $item */
    $fullPath = $item->getPathname();
    $rel = str_replace("\\", "/", substr($fullPath, $baseLen));
    $segments = explode("/", $rel);
    $topLevel = $segments[0];
    $leafName = $item->getFilename();

    foreach ($segments as $segment) {
        if (in_array($segment, $forbiddenSegments, true)) {
            $violations[] = "Verbotenes Pfad-Segment \x27{$segment}\x27 in: {$rel}";
        }
    }
    if (in_array($topLevel, $forbiddenTopLevel, true)) {
        $violations[] = "Verbotener Top-Level-Eintrag: {$rel}";
    }
    foreach ($forbiddenRelativePaths as $forbiddenRel) {
        if ($rel === $forbiddenRel || str_starts_with($rel, $forbiddenRel . "/")) {
            $violations[] = "Verbotener Pfad im Release-Paket: {$rel}";
        }
    }

    if ($item->isFile() || $item->isLink()) {
        $fileCount++;
        if (in_array($leafName, $forbiddenFileNames, true)) {
            $violations[] = "Verbotene Datei im Release-Paket: {$rel}";
        }
        if (str_starts_with($leafName, ".env.") && $leafName !== ".env.example") {
            $violations[] = "Verbotene Umgebungsdatei im Release-Paket: {$rel}";
        }
        if (str_ends_with($leafName, ".local.php")) {
            $violations[] = "Verbotene lokale PHP-Konfiguration: {$rel}";
        }
        $dotPos = strrpos($leafName, ".");
        if ($dotPos !== false && $dotPos > 0) {
            $ext = strtolower(substr($leafName, $dotPos));
            if (in_array($ext, $forbiddenExtensions, true)) {
                $violations[] = "Verbotene Dateiendung \x27{$ext}\x27 in: {$rel}";
            }
        }
        if (str_starts_with($rel, "var/cache/") && $leafName !== ".gitkeep") {
            $violations[] = "Unerwartete Cache-Datei im Release-Paket: {$rel}";
        }
        if (str_starts_with($rel, "var/log/") && $leafName !== ".gitkeep") {
            $violations[] = "Unerwartete Log-Datei im Release-Paket: {$rel}";
        }
    }
}

$requiredFiles = [
    "bin/doctrine",
    "composer.json",
    "composer.lock",
    "config/.htaccess",
    "config/bootstrap.example.php",
    "config/routes.php",
    "config/htaccess/README.md",
    "config/htaccess/two-subdomain-shared-docroot.htaccess.example",
    "config/htaccess/ui-subdomain.htaccess.example",
    "config/htaccess/ping-subdomain.htaccess.example",
    "docs/sbom.cdx.json",
    "public/.htaccess",
    "public/index.php",
    "resources/lang/de.php",
    "resources/data/common-passwords.txt",
    "var/.htaccess",
    "var/cache/.gitkeep",
    "var/log/.gitkeep",
    "vendor/autoload.php",
    "vendor/composer/installed.json",
];
foreach ($requiredFiles as $req) {
    if (!is_file($stagingDir . "/" . $req)) {
        $violations[] = "Pflichtdatei fehlt im Staging-Paket: {$req}";
    }
}

$prodPackageCount = 0;
$installedJsonPath = $stagingDir . "/vendor/composer/installed.json";
if (is_file($installedJsonPath)) {
    $installedData = json_decode((string) file_get_contents($installedJsonPath), true);
    if (!is_array($installedData)) {
        $violations[] = "vendor/composer/installed.json ist kein gültiges JSON.";
    } else {
        if (($installedData["dev"] ?? false) === true) {
            $violations[] = "vendor/composer/installed.json meldet dev=true statt --no-dev.";
        }
        if (is_array($installedData["dev-package-names"] ?? null) && count($installedData["dev-package-names"]) > 0) {
            $violations[] = "vendor/composer/installed.json enthält noch dev-package-names.";
        }
        if (is_array($installedData["packages"] ?? null)) {
            $prodPackageCount = count($installedData["packages"]);
            foreach ($installedData["packages"] as $pkg) {
                $name = is_array($pkg) ? (string) ($pkg["name"] ?? "") : "";
                if (in_array($name, ["phpunit/phpunit", "phpstan/phpstan", "phpstan/phpstan-strict-rules"], true)) {
                    $violations[] = "Dev-Paket gefunden in vendor/composer/installed.json: {$name}";
                }
            }
        }
    }
}

$exampleBootstrap = $stagingDir . "/config/bootstrap.example.php";
if (is_file($exampleBootstrap)) {
    $exampleContent = (string) file_get_contents($exampleBootstrap);
    if (preg_match("/\x27debug\x27\s*=>\s*false/", $exampleContent) !== 1) {
        $violations[] = "config/bootstrap.example.php enthält nicht `\x27debug\x27 => false`.";
    }
    if (preg_match("/\x27environment\x27\s*=>\s*\x27production\x27/", $exampleContent) !== 1) {
        $violations[] = "config/bootstrap.example.php enthält nicht `\x27environment\x27 => \x27production\x27`.";
    }
}

foreach (["config/.htaccess", "var/.htaccess"] as $protectedHt) {
    $htPath = $stagingDir . "/" . $protectedHt;
    if (is_file($htPath)) {
        $htContent = (string) file_get_contents($htPath);
        if (!str_contains($htContent, "Require all denied")) {
            $violations[] = "{$protectedHt} enthält nicht `Require all denied`.";
        }
    }
}

if (count($violations) > 0) {
    fwrite(STDERR, "Release-Sicherheitsaudit fehlgeschlagen:\n");
    foreach ($violations as $v) {
        fwrite(STDERR, "  - {$v}\n");
    }
    exit(1);
}

echo $fileCount . ":" . $prodPackageCount;
' "$STAGING_DIR")" || fail_build "Post-Build-Sicherheitsaudit fehlgeschlagen."

FILE_COUNT="${AUDIT_STATS%%:*}"
PROD_PACKAGE_COUNT="${AUDIT_STATS##*:}"
write_pass "Staging-Audit bestanden: ${FILE_COUNT} Dateien, ${PROD_PACKAGE_COUNT} Produktionspakete, 0 Verstöße."

# ------------------------------------------------------------------------------
# 5. POSIX-kompatibles ZIP-Archiv + SHA-256 + Manifest erzeugen
# ------------------------------------------------------------------------------
write_step "Erzeuge POSIX-kompatibles SFTP-Release-Archiv: ${TARGET_ZIP_PATH}"

ZIP_ENTRIES="$(php -r '
declare(strict_types=1);

$sourceDir = realpath($argv[1]);
$zipPath = $argv[2];
if ($sourceDir === false || !is_dir($sourceDir)) {
    fwrite(STDERR, "Quellverzeichnis fehlt.\n");
    exit(1);
}

$files = [];
$iterator = new RecursiveIteratorIterator(
    new RecursiveDirectoryIterator($sourceDir, FilesystemIterator::SKIP_DOTS),
    RecursiveIteratorIterator::LEAVES_ONLY
);
$baseLen = strlen($sourceDir) + 1;
foreach ($iterator as $file) {
    /** @var SplFileInfo $file */
    if ($file->isFile()) {
        $rel = str_replace("\\", "/", substr($file->getPathname(), $baseLen));
        $files[$rel] = $file->getPathname();
    }
}
ksort($files, SORT_STRING);

$zip = new ZipArchive();
$opened = $zip->open($zipPath, ZipArchive::CREATE | ZipArchive::OVERWRITE);
if ($opened !== true) {
    fwrite(STDERR, "Konnte ZIP-Archiv nicht erstellen (Code {$opened}).\n");
    exit(1);
}
foreach ($files as $entryName => $fullPath) {
    if (!$zip->addFile($fullPath, $entryName)) {
        $zip->close();
        fwrite(STDERR, "Konnte Datei nicht zum ZIP hinzufügen: {$entryName}\n");
        exit(1);
    }
}
if (!$zip->close()) {
    fwrite(STDERR, "Konnte ZIP-Archiv nicht sauber abschließen.\n");
    exit(1);
}
echo (string) count($files);
' "$STAGING_DIR" "$TMP_ZIP_PATH")" || fail_build "ZIP-Erstellung fehlgeschlagen."

if [[ "$ZIP_ENTRIES" -ne "$FILE_COUNT" ]]; then
    fail_build "ZIP-Eintragszahl (${ZIP_ENTRIES}) stimmt nicht mit Staging-Dateianzahl (${FILE_COUNT}) überein."
fi

ZIP_HASH="$(sha256sum "$TMP_ZIP_PATH" | awk '{print $1}')"
ZIP_FILE_NAME="$(basename "$TARGET_ZIP_PATH")"
BUILT_AT_UTC="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"

# Artefakte ins Zielverzeichnis schreiben
cp -f "$TMP_ZIP_PATH" "$TARGET_ZIP_PATH"
printf '%s  %s\n' "$ZIP_HASH" "$ZIP_FILE_NAME" > "$TARGET_SHA256_PATH"

if [[ "$ZIP_ONLY" -eq 0 ]]; then
    if [[ "$TARGET_STAGING_DIR" == "/" || "$TARGET_STAGING_DIR" == "$REPO_ROOT" || "$TARGET_STAGING_DIR" == "$OUTPUT_ROOT" ]]; then
        fail_build "Unsicherer Ziel-Staging-Pfad erkannt: ${TARGET_STAGING_DIR}"
    fi
    write_step "Exportiere entpackten SFTP-Ordner nach: ${TARGET_STAGING_DIR}"
    rm -rf "$TARGET_STAGING_DIR"
    mkdir -p "$TARGET_STAGING_DIR"
    cp -r "${STAGING_DIR}/." "$TARGET_STAGING_DIR/"
fi

php -r '
declare(strict_types=1);

$migFiles = glob($argv[15] . "/*.php");
if ($migFiles === false) {
    $migFiles = [];
}
sort($migFiles, SORT_STRING);
$migrations = [];
foreach ($migFiles as $mf) {
    $migrations[basename($mf)] = hash_file("sha256", $mf);
}

$manifest = [
    "release_name"        => $argv[1],
    "version"             => $argv[2],
    "version_source"      => $argv[3],
    "git_commit"          => $argv[4],
    "built_at_utc"        => $argv[5],
    "composer_runtime"    => "wsl-native",
    "composer_audit_ran"  => ($argv[6] === "1"),
    "checks_ran"          => ($argv[7] === "1"),
    "zip_only"            => ($argv[8] === "1"),
    "file_count"          => (int) $argv[9],
    "zip_entry_count"     => (int) $argv[10],
    "production_packages" => (int) $argv[11],
    "zip_file"            => $argv[12],
    "zip_sha256"          => $argv[13],
    "staging_directory"   => ($argv[8] === "1") ? null : $argv[1],
    "migrations"          => $migrations,
    "asvs_checks_passed"  => ["V13.4.1", "V13.4.2", "V15.2.3"],
];

$json = json_encode($manifest, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
file_put_contents($argv[14], $json . "\n");
' \
    "$RELEASE_NAME" \
    "$VERSION" \
    "$VERSION_SOURCE" \
    "$GIT_SHA" \
    "$BUILT_AT_UTC" \
    "$((1 - SKIP_AUDIT))" \
    "$WITH_CHECKS" \
    "$ZIP_ONLY" \
    "$FILE_COUNT" \
    "$ZIP_ENTRIES" \
    "$PROD_PACKAGE_COUNT" \
    "$ZIP_FILE_NAME" \
    "$ZIP_HASH" \
    "$TARGET_MANIFEST_PATH" \
    "${STAGING_DIR}/migrations"

write_pass "ZIP erstellt (${ZIP_ENTRIES} Dateien) – SHA-256: ${ZIP_HASH}"
printf '\n%bRelease-Paket erfolgreich erstellt:%b\n' "$COLOR_GREEN" "$COLOR_RESET"
if [[ "$ZIP_ONLY" -eq 0 ]]; then
    printf '  SFTP-Ordner : %s\n' "$TARGET_STAGING_DIR"
fi
printf '  ZIP-Archiv  : %s\n' "$TARGET_ZIP_PATH"
printf '  SHA-256     : %s\n' "$TARGET_SHA256_PATH"
printf '  Manifest    : %s\n' "$TARGET_MANIFEST_PATH"
if command -v wslpath >/dev/null 2>&1; then
    if win_out="$(wslpath -w "$OUTPUT_ROOT" 2>/dev/null)" && [[ -n "$win_out" ]]; then
        printf '  Windows-Pfad: %s\n' "$win_out"
    fi
fi
printf '\n%bNächste Schritte siehe docs/world4you-deployment-checklist.md%b\n' "$COLOR_CYAN" "$COLOR_RESET"
