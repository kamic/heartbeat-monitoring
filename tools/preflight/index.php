<?php

declare(strict_types=1);

/**
 * Heartbeat Monitoring – Eigenständiger Webspace-Pre-Flight-Check (Single-File).
 *
 * Verwendung:
 *   1. Diese Datei vor dem eigentlichen Deployment auf den Ziel-Webspace (z. B. World4You)
 *      hochladen und im Browser per HTTPS aufrufen.
 *   2. Alle Pflichtprüfungen (PHP >= 8.5, Erweiterungen, Kryptografie-Selbsttests, php.ini)
 *      kontrollieren und ggf. im Kundenbereich anpassen.
 *   3. WICHTIG (OWASP ASVS 5.0.0 V13.4.2 / V13.4.5):
 *      Diese Diagnose-Datei nach dem Test UNBEDINGT wieder vom Webspace löschen!
 *
 * Hinweis zur Kompatibilität:
 *   Bewusst ohne Composer-Abhängigkeiten und ohne PHP-8.5-exklusive Syntax geschrieben,
 *   damit die Seite auch dann sauber rendert (und den Versionsfehler klar anzeigt),
 *   wenn im Hosting-Panel zunächst noch PHP 8.0–8.4 aktiv ist.
 */

if (PHP_SAPI !== 'cli') {
    if (function_exists('header_remove')) {
        header_remove('X-Powered-By');
    }

    try {
        $cspNonce = bin2hex(random_bytes(16));
    } catch (Throwable $e) {
        $cspNonce = hash('sha256', microtime(true) . ':' . (string) PHP_VERSION_ID);
    }

    header('Content-Type: text/html; charset=UTF-8');
    header('X-Content-Type-Options: nosniff');
    header('Referrer-Policy: no-referrer');
    header('X-Frame-Options: DENY');
    header('Cross-Origin-Opener-Policy: same-origin');
    header('Cross-Origin-Resource-Policy: same-origin');
    header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
    header('Pragma: no-cache');
    header('X-Robots-Tag: noindex, nofollow, noarchive');
    header(
        "Content-Security-Policy: default-src 'none'; style-src 'nonce-" . $cspNonce
        . "'; img-src 'self' data:; form-action 'none'; base-uri 'none'; frame-ancestors 'none'; object-src 'none'"
    );
} else {
    $cspNonce = 'cli-preview-nonce';
}

/**
 * HTML-Escaping (OWASP ASVS V1.2.1).
 */
function hb_escape(string $value): string
{
    return htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

/**
 * Parst PHP-Ini-Größenangaben (z. B. 128M, 512K, 1G) in Bytes.
 * Gibt -1 für unbegrenzt oder null bei nicht lesbarem Wert zurück.
 */
function hb_parse_bytes(string $raw): ?int
{
    $trimmed = trim($raw);
    if ($trimmed === '') {
        return null;
    }
    if ($trimmed === '-1') {
        return -1;
    }

    if (preg_match('/^([0-9]+)\s*([KMGTP])?B?$/i', $trimmed, $matches) !== 1) {
        return null;
    }

    $value = (int) $matches[1];
    $unit = isset($matches[2]) ? strtoupper($matches[2]) : '';

    $multipliers = [
        '' => 1,
        'K' => 1024,
        'M' => 1024 * 1024,
        'G' => 1024 * 1024 * 1024,
        'T' => 1024 * 1024 * 1024 * 1024,
        'P' => 1024 * 1024 * 1024 * 1024 * 1024,
    ];

    return $value * ($multipliers[$unit] ?? 1);
}

/**
 * Formatiert Bytes lesbar in MiB/GiB.
 */
function hb_format_bytes(?int $bytes, string $fallback): string
{
    if ($bytes === null) {
        return $fallback !== '' ? $fallback : 'unbekannt';
    }
    if ($bytes === -1) {
        return 'unbegrenzt (-1)';
    }
    if ($bytes >= 1024 * 1024 * 1024) {
        return sprintf('%.2f GiB', $bytes / (1024 * 1024 * 1024));
    }
    if ($bytes >= 1024 * 1024) {
        return sprintf('%.1f MiB', $bytes / (1024 * 1024));
    }
    if ($bytes >= 1024) {
        return sprintf('%.1f KiB', $bytes / 1024);
    }

    return $bytes . ' B';
}

/**
 * Prüft einen booleschen php.ini-Wert konsistent.
 */
function hb_ini_bool(string $key): bool
{
    $raw = ini_get($key);
    if ($raw === false) {
        return false;
    }

    $normalized = strtolower(trim($raw));

    return in_array($normalized, ['1', 'on', 'true', 'yes'], true);
}

/**
 * Liest gesperrte Funktionen aus `disable_functions` als kleingeschriebene Liste.
 *
 * @return array<int, string>
 */
function hb_disabled_functions(): array
{
    $raw = ini_get('disable_functions');
    if ($raw === false || trim($raw) === '') {
        return [];
    }

    $parts = explode(',', $raw);
    $result = [];
    foreach ($parts as $part) {
        $name = strtolower(trim($part));
        if ($name !== '') {
            $result[] = $name;
        }
    }

    return array_values(array_unique($result));
}

/**
 * Baut einen einheitlichen Prüfungs-Eintrag.
 *
 * @return array{name: string, status: string, actual: string, required: string, note: string}
 */
function hb_check(string $name, string $status, string $actual, string $required, string $note): array
{
    return [
        'name' => $name,
        'status' => $status, // 'ok' | 'warn' | 'fail' | 'info'
        'actual' => $actual,
        'required' => $required,
        'note' => $note,
    ];
}

/**
 * Prüft, ob die aktuelle Anfrage über HTTPS eingegangen ist.
 */
function hb_is_https_request(): bool
{
    $https = isset($_SERVER['HTTPS']) && is_string($_SERVER['HTTPS'])
        ? strtolower(trim($_SERVER['HTTPS']))
        : '';
    if ($https !== '' && $https !== 'off' && $https !== '0') {
        return true;
    }

    $port = isset($_SERVER['SERVER_PORT']) ? (string) $_SERVER['SERVER_PORT'] : '';
    if ($port === '443') {
        return true;
    }

    $scheme = isset($_SERVER['REQUEST_SCHEME']) && is_string($_SERVER['REQUEST_SCHEME'])
        ? strtolower(trim($_SERVER['REQUEST_SCHEME']))
        : '';

    return $scheme === 'https';
}

$disabledFunctions = hb_disabled_functions();
$utcNow = (new DateTimeImmutable('now', new DateTimeZone('UTC')))->format('Y-m-d H:i:s') . ' UTC';

// =============================================================================
// 1. PHP-Laufzeit & Systembasis
// =============================================================================
$runtimeChecks = [];

$phpVersionOk = version_compare(PHP_VERSION, '8.5.0', '>=');
$runtimeChecks[] = hb_check(
    'PHP-Version',
    $phpVersionOk ? 'ok' : 'fail',
    PHP_VERSION,
    '>= 8.5.0',
    $phpVersionOk
        ? 'Anforderung aus composer.json (php ^8.5) erfüllt.'
        : 'Bitte im World4You Kundenbereich unter Webspace → PHP-Einstellungen auf PHP 8.5 umstellen.'
);

$is64Bit = PHP_INT_SIZE >= 8;
$runtimeChecks[] = hb_check(
    'CPU-Architektur (Integer-Größe)',
    $is64Bit ? 'ok' : 'fail',
    ($is64Bit ? '64-Bit' : '32-Bit') . ' (' . (PHP_INT_SIZE * 8) . ' Bit)',
    '64-Bit',
    $is64Bit
        ? 'Erforderlich für 64-Bit-Zeitstempel (> 2038), Metriken und Kryptografie.'
        : '32-Bit-PHP wird nicht unterstützt.'
);

$runtimeChecks[] = hb_check(
    'PHP-SAPI / Ausführungsmodus',
    'info',
    PHP_SAPI,
    'FPM / FastCGI / Apache',
    'Auf Shared-Webhosting ist fpm-fcgi oder cgi-fcgi der erwartete Standard.'
);

$configuredTz = ini_get('date.timezone');
$tzValue = trim($configuredTz) !== '' ? trim($configuredTz) : '(nicht explizit gesetzt)';
$runtimeChecks[] = hb_check(
    'Systemzeit & date.timezone',
    'info',
    $utcNow . ' / ' . $tzValue,
    'UTC-fähig (App nutzt intern UTC)',
    'Heartbeat Monitoring speichert alle Zeitstempel strikt in UTC und rechnet für UI/Digest um.'
);

// =============================================================================
// 2. PHP-Erweiterungen (Pflicht & Empfohlen)
// =============================================================================
$extensionChecks = [];

$requiredExtensions = [
    ['pdo', 'Datenbank-Abstraktion (Doctrine DBAL/ORM)'],
    ['pdo_mysql', 'MySQL-/MariaDB-Treiber für World4You-Datenbank'],
    ['sodium', 'libsodium AEAD-Verschlüsselung (XChaCha20-Poly1305) & Argon2id-Backup-KDF'],
    ['openssl', 'TLS >= 1.2 für SMTP/IMAP, WebAuthn-Signaturen & Zertifikatsprüfung'],
    ['curl', 'SafeHttpClient für Outbound-Alarme, Watchdog & In-App-Update-/CVE-Check'],
    ['mbstring', 'Sichere UTF-8-Zeichenkettenverarbeitung'],
    ['intl', 'Slug-Transliteration (Umlaute/Unicode) & Lokalisierung'],
    ['bcmath', 'Präzise Arithmetik (WebAuthn/Passkeys & Schwellwert-Berechnungen)'],
    ['gmp', 'Kryptografische Großzahl-Operationen (WebAuthn/COSE)'],
    ['fileinfo', 'Sichere Dateityp-/Upload-Prüfung beim .hbbak-Restore (ASVS V5.2)'],
    ['zlib', 'Gzip-Kompression & Streaming-Inflate für verschlüsselte .hbbak-Backups'],
    ['json', 'JSON-Parsing/-Serialisierung für APIs, Metriken, Cron & Backups'],
    ['hash', 'SHA-256 Session-/Token-Hashes & HMAC-Webhook-Signaturen'],
    ['dom', 'XML-/DOM-Verarbeitung (u. a. WebAuthn-Metadaten & SVG-Verifikation)'],
    ['xml', 'XML-Basisunterstützung für Bibliotheken'],
    ['ctype', 'Zeichenklassen-Prüfungen (Twig & Symfony-Komponenten)'],
    ['filter', 'Eingabe-/IP-/URL-Filter (u. a. SSRF-IP-Prüfung im SafeHttpClient)'],
];

foreach ($requiredExtensions as $extSpec) {
    $extName = $extSpec[0];
    $purpose = $extSpec[1];
    $loaded = extension_loaded($extName);
    $extVer = $loaded ? phpversion($extName) : false;
    $actual = $loaded
        ? ('geladen' . (is_string($extVer) && $extVer !== '' ? ' (' . $extVer . ')' : ''))
        : 'NICHT geladen';

    if ($extName === 'openssl' && $loaded && defined('OPENSSL_VERSION_TEXT')) {
        $actual .= ' – ' . OPENSSL_VERSION_TEXT;
    }
    if ($extName === 'sodium' && $loaded && defined('SODIUM_LIBRARY_VERSION')) {
        $actual .= ' – libsodium ' . SODIUM_LIBRARY_VERSION;
    }
    if ($extName === 'curl' && $loaded && function_exists('curl_version')) {
        $curlInfo = curl_version();
        if (is_array($curlInfo) && isset($curlInfo['version']) && is_string($curlInfo['version'])) {
            $sslPart = isset($curlInfo['ssl_version']) && is_string($curlInfo['ssl_version'])
                ? ' / ' . $curlInfo['ssl_version']
                : '';
            $actual = 'geladen (' . $curlInfo['version'] . $sslPart . ')';
        }
    }

    $extensionChecks[] = hb_check(
        'ext-' . $extName,
        $loaded ? 'ok' : 'fail',
        $actual,
        'Erforderlich',
        $purpose
    );
}

// Optionale / empfohlene Erweiterungen
$opcacheLoaded = extension_loaded('Zend OPcache');
$opcacheEnabled = $opcacheLoaded && hb_ini_bool('opcache.enable');
$extensionChecks[] = hb_check(
    'Zend OPcache (optional)',
    $opcacheEnabled ? 'ok' : 'warn',
    $opcacheEnabled ? 'aktiv' : ($opcacheLoaded ? 'geladen, aber deaktiviert' : 'nicht geladen'),
    'Empfohlen (Performance)',
    'Beschleunigt PHP 8.5, Doctrine ORM und Twig deutlich auf Shared-Webhosting.'
);

$sqliteLoaded = extension_loaded('pdo_sqlite');
$extensionChecks[] = hb_check(
    'ext-pdo_sqlite (optional)',
    'info',
    $sqliteLoaded ? 'geladen' : 'nicht geladen',
    'Optional (nur lokal/Tests)',
    'Für den Produktivbetrieb auf World4You nicht nötig (dort wird pdo_mysql genutzt).'
);

// =============================================================================
// 3. Kryptografie- & Laufzeit-Selbsttests (live)
// =============================================================================
$selftestChecks = [];

// 3.1 CSPRNG
try {
    $rand = random_bytes(32);
    $csprngOk = strlen($rand) === 32;
    $selftestChecks[] = hb_check(
        'CSPRNG (random_bytes)',
        $csprngOk ? 'ok' : 'fail',
        $csprngOk ? '256-Bit Zufall erfolgreich erzeugt' : 'Unerwartete Länge',
        'Funktionsfähig',
        'Basis für Session-IDs, CSRF-Token, Ping-Token und AEAD-Nonces (ASVS V11.4).'
    );
} catch (Throwable $e) {
    $selftestChecks[] = hb_check(
        'CSPRNG (random_bytes)',
        'fail',
        'Fehler beim Aufruf',
        'Funktionsfähig',
        'Kryptografischer Zufallszahlengenerator steht nicht zur Verfügung.'
    );
}

// 3.2 Argon2id
$argon2Available = defined('PASSWORD_ARGON2ID');
$argon2Ok = false;
if ($argon2Available) {
    try {
        $testHash = password_hash('preflight-selftest', PASSWORD_ARGON2ID, [
            'memory_cost' => 1024,
            'time_cost' => 1,
            'threads' => 1,
        ]);
        $argon2Ok = password_verify('preflight-selftest', $testHash);
    } catch (Throwable $e) {
        $argon2Ok = false;
    }
}
$selftestChecks[] = hb_check(
    'Passwort-Hashing (PASSWORD_ARGON2ID)',
    $argon2Ok ? 'ok' : 'fail',
    $argon2Ok ? 'Argon2id Hash & Verify bestanden' : ($argon2Available ? 'Selbsttest fehlgeschlagen' : 'Konstante fehlt'),
    'Erforderlich',
    'Erforderlich für Benutzerpasswörter und Recovery-Codes nach OWASP ASVS V11.4.4.'
);

// 3.3 libsodium XChaCha20-Poly1305 AEAD & Argon2id KDF
$sodiumAeadOk = false;
if (
    function_exists('sodium_crypto_aead_xchacha20poly1305_ietf_encrypt')
    && function_exists('sodium_crypto_aead_xchacha20poly1305_ietf_decrypt')
    && function_exists('sodium_crypto_pwhash')
) {
    try {
        $key = random_bytes(SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_KEYBYTES);
        $nonce = random_bytes(SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES);
        $plain = 'heartbeat-preflight-aead-ok';
        $aad = 'v1:preflight';
        $cipher = sodium_crypto_aead_xchacha20poly1305_ietf_encrypt($plain, $aad, $nonce, $key);
        $decrypted = sodium_crypto_aead_xchacha20poly1305_ietf_decrypt($cipher, $aad, $nonce, $key);
        $sodiumAeadOk = ($decrypted === $plain);
    } catch (Throwable $e) {
        $sodiumAeadOk = false;
    }
}
$selftestChecks[] = hb_check(
    'libsodium AEAD (XChaCha20-Poly1305) + pwhash',
    $sodiumAeadOk ? 'ok' : 'fail',
    $sodiumAeadOk ? 'Encrypt/Decrypt-Roundtrip bestanden' : 'Nicht verfügbar oder fehlgeschlagen',
    'Erforderlich',
    'Verschlüsselt DB-Secrets (SMTP, IMAP, TOTP, Alarmkanäle) sowie .hbbak-Backups.'
);

// 3.4 zlib Streaming-Inflate
$zlibStreamOk = false;
if (function_exists('gzencode') && function_exists('inflate_init') && function_exists('inflate_add')) {
    $gz = gzencode('heartbeat-preflight-gzip-check');
    $ctx = inflate_init(ZLIB_ENCODING_GZIP);
    if (is_string($gz) && $ctx !== false) {
        $out = inflate_add($ctx, $gz, ZLIB_FINISH);
        $zlibStreamOk = ($out === 'heartbeat-preflight-gzip-check');
    }
}
$selftestChecks[] = hb_check(
    'Backup-Kompression (zlib Streaming-Inflate)',
    $zlibStreamOk ? 'ok' : 'fail',
    $zlibStreamOk ? 'Gzip- & Streaming-Inflate-Roundtrip bestanden' : 'Nicht verfügbar oder fehlgeschlagen',
    'Erforderlich',
    'Wird für geschützte Dekompression (100-MiB-Limit) beim .hbbak-Restore benötigt.'
);

// 3.5 Outbound TLS-Stream-Transport (Pure-PHP-IMAP & SMTP-TLS)
$transports = function_exists('stream_get_transports') ? stream_get_transports() : [];
$hasTlsTransport = in_array('tls', $transports, true) && in_array('ssl', $transports, true);
$streamSocketUsable = function_exists('stream_socket_client') && !in_array('stream_socket_client', $disabledFunctions, true);
$tlsStreamOk = $hasTlsTransport && $streamSocketUsable;
$selftestChecks[] = hb_check(
    'TLS-Sockets (stream_socket_client + tls/ssl)',
    $tlsStreamOk ? 'ok' : 'fail',
    $tlsStreamOk ? 'Verfügbar (tls & ssl registriert)' : 'Fehlt oder per disable_functions gesperrt',
    'Erforderlich',
    'Erforderlich für Symfony Mailer (SMTP-TLS) und Pure-PHP-TLS-IMAP (ohne ext-imap).'
);

// 3.6 cURL HTTPS / TLS Support
$curlSslOk = false;
if (function_exists('curl_version') && !in_array('curl_exec', $disabledFunctions, true)) {
    $cv = curl_version();
    if (is_array($cv) && isset($cv['features']) && is_int($cv['features']) && defined('CURL_VERSION_SSL')) {
        $curlSslOk = ($cv['features'] & CURL_VERSION_SSL) !== 0;
    }
}
$selftestChecks[] = hb_check(
    'cURL mit SSL/TLS-Unterstützung',
    $curlSslOk ? 'ok' : 'fail',
    $curlSslOk ? 'HTTPS-Support aktiv & curl_exec erlaubt' : 'Kein SSL-Support oder curl_exec gesperrt',
    'Erforderlich',
    'Wird von SafeHttpClient (Pushover, ntfy, Telegram, Discord, Slack, Watchdog, Update-Check) genutzt.'
);

// 3.7 Kritische Funktionen nicht gesperrt
$neededFunctions = [
    'curl_init',
    'curl_exec',
    'stream_socket_client',
    'random_bytes',
    'password_hash',
    'hash_equals',
    'header_remove',
    'dns_get_record',
];
$blockedNeeded = [];
foreach ($neededFunctions as $fn) {
    if (in_array($fn, $disabledFunctions, true) || !function_exists($fn)) {
        $blockedNeeded[] = $fn;
    }
}
$selftestChecks[] = hb_check(
    'Prüfung disable_functions',
    count($blockedNeeded) === 0 ? 'ok' : 'fail',
    count($blockedNeeded) === 0
        ? 'Alle benötigten PHP-Funktionen freigegeben'
        : 'Gesperrt/fehlend: ' . implode(', ', $blockedNeeded),
    'Keine benötigte Funktion gesperrt',
    'Prüft u. a. dns_get_record (SSRF-DNS-Pinning), curl_exec, stream_socket_client und header_remove.'
);

// =============================================================================
// 4. PHP-Konfiguration (`php.ini`) & OWASP-ASVS-Härtung
// =============================================================================
$iniChecks = [];

$displayErrors = hb_ini_bool('display_errors');
$iniChecks[] = hb_check(
    'display_errors',
    $displayErrors ? 'warn' : 'ok',
    $displayErrors ? 'On (aktiviert)' : 'Off (deaktiviert)',
    'Off (ASVS V13.4.2)',
    $displayErrors
        ? 'Empfehlung: Im Hosting-Panel deaktivieren. Die App schaltet es zur Laufzeit zusätzlich ab.'
        : 'Fehlermeldungen werden nicht im Browser ausgegeben.'
);

$displayStartupErrors = hb_ini_bool('display_startup_errors');
$iniChecks[] = hb_check(
    'display_startup_errors',
    $displayStartupErrors ? 'warn' : 'ok',
    $displayStartupErrors ? 'On (aktiviert)' : 'Off (deaktiviert)',
    'Off (ASVS V13.4.2)',
    'Verhindert das Ausgeben von PHP-Startfehlern an Besucher.'
);

$exposePhp = hb_ini_bool('expose_php');
$iniChecks[] = hb_check(
    'expose_php',
    $exposePhp ? 'warn' : 'ok',
    $exposePhp ? 'On (sendet X-Powered-By)' : 'Off',
    'Off (empfohlen)',
    $exposePhp
        ? 'Empfehlung: Wenn möglich deaktivieren. public/.htaccess und public/index.php entfernen X-Powered-By zusätzlich.'
        : 'PHP-Version wird nicht per X-Powered-By-Header offengelegt.'
);

$allowUrlInclude = hb_ini_bool('allow_url_include');
$iniChecks[] = hb_check(
    'allow_url_include',
    $allowUrlInclude ? 'fail' : 'ok',
    $allowUrlInclude ? 'On (UNSICHER!)' : 'Off',
    'Off (zwingend)',
    'Muss aus Sicherheitsgründen strikt deaktiviert sein.'
);

$memoryStr = ini_get('memory_limit');
$memoryBytes = hb_parse_bytes($memoryStr);
if ($memoryBytes === -1 || ($memoryBytes !== null && $memoryBytes >= 128 * 1024 * 1024)) {
    $memoryStatus = 'ok';
    $memoryNote = 'Ausreichend für Argon2id (64 MiB), Doctrine ORM und .hbbak-Backup/Restore.';
} elseif ($memoryBytes !== null && $memoryBytes >= 64 * 1024 * 1024) {
    $memoryStatus = 'warn';
    $memoryNote = 'Knapp bemessen: Argon2id-KDF nutzt 64 MiB; mindestens 128M (besser 256M) empfohlen.';
} else {
    $memoryStatus = 'fail';
    $memoryNote = 'Zu niedrig für Argon2id (64 MiB) und Backup/Restore. Bitte auf mind. 128M erhöhen.';
}
$iniChecks[] = hb_check(
    'memory_limit',
    $memoryStatus,
    hb_format_bytes($memoryBytes, $memoryStr) . ($memoryStr !== '' ? ' [' . $memoryStr . ']' : ''),
    '>= 128M (empfohlen 256M)',
    $memoryNote
);

$maxExecRaw = ini_get('max_execution_time');
$maxExec = is_numeric(trim($maxExecRaw)) ? (int) trim($maxExecRaw) : 0;
if ($maxExec === 0 || $maxExec >= 30) {
    $execStatus = 'ok';
    $execNote = 'Genug Spielraum für /cron/run (< 15 s Zeitbudget), DB-Migrationen und Restore.';
} elseif ($maxExec >= 15) {
    $execStatus = 'warn';
    $execNote = 'Für /cron/run knapp ausreichend, für große Backups/Restores sind >= 30 s empfohlen.';
} else {
    $execStatus = 'fail';
    $execNote = 'Zu kurz: /cron/run arbeitet mit bis zu 14 s Zeitbudget; mind. 30 s empfohlen.';
}
$iniChecks[] = hb_check(
    'max_execution_time',
    $execStatus,
    $maxExec === 0 ? 'unbegrenzt (0 s)' : ($maxExec . ' s'),
    '>= 30 s (oder 0)',
    $execNote
);

$uploadRaw = ini_get('upload_max_filesize');
$uploadStr = is_string($uploadRaw) ? $uploadRaw : '';
$uploadBytes = hb_parse_bytes($uploadStr);
$uploadOk = $uploadBytes === -1 || ($uploadBytes !== null && $uploadBytes >= 50 * 1024 * 1024);
$iniChecks[] = hb_check(
    'upload_max_filesize',
    $uploadOk ? 'ok' : 'warn',
    hb_format_bytes($uploadBytes, $uploadStr) . ($uploadStr !== '' ? ' [' . $uploadStr . ']' : ''),
    '>= 50M (für .hbbak-Restore)',
    $uploadOk
        ? 'Deckt das maximale Backup-Upload-Limit der Anwendung (50 MiB) vollständig ab.'
        : 'Für kleine Backups oft ausreichend, aber kleiner als das App-Limit (50 MiB).'
);

$postRaw = ini_get('post_max_size');
$postStr = is_string($postRaw) ? $postRaw : '';
$postBytes = hb_parse_bytes($postStr);
$postOk = $postBytes === -1 || ($postBytes !== null && $postBytes >= 50 * 1024 * 1024);
$iniChecks[] = hb_check(
    'post_max_size',
    $postOk ? 'ok' : 'warn',
    hb_format_bytes($postBytes, $postStr) . ($postStr !== '' ? ' [' . $postStr . ']' : ''),
    '>= 50M (besser >= 52M)',
    'Sollte mindestens so groß wie upload_max_filesize sein, damit .hbbak-Uploads nicht abbrechen.'
);

$openBasedirRaw = ini_get('open_basedir');
$hasOpenBasedir = is_string($openBasedirRaw) && trim($openBasedirRaw) !== '';
$iniChecks[] = hb_check(
    'open_basedir',
    'info',
    $hasOpenBasedir ? 'aktiv (eingeschränkt auf Hosting-Verzeichnis)' : 'nicht gesetzt',
    'Information',
    'Auf Shared-Hosting üblich. Sicherstellen, dass config/ und var/ innerhalb des erlaubten Bereichs liegen.'
);

// =============================================================================
// 5. Webserver, HTTPS & Schreibrechte
// =============================================================================
$serverChecks = [];

$isHttps = hb_is_https_request();
if (PHP_SAPI === 'cli') {
    $serverChecks[] = hb_check(
        'HTTPS-Verbindung',
        'info',
        'CLI-Aufruf (kein HTTP-Request)',
        'HTTPS im Browser',
        'Im Browser über https:// testen, um Let’s Encrypt & TLS direkt mitzuprüfen.'
    );
} else {
    $serverChecks[] = hb_check(
        'HTTPS-Verbindung (aktueller Aufruf)',
        $isHttps ? 'ok' : 'warn',
        $isHttps ? 'HTTPS aktiv' : 'Unverschlüsseltes HTTP erkannt',
        'HTTPS (Let’s Encrypt)',
        $isHttps
            ? 'TLS ist für diese Subdomain aktiv. Nach Go-Live zusätzlich per Qualys SSL Labs prüfen.'
            : 'Bitte Let’s Encrypt für beide Subdomains aktivieren und über https:// testen.'
    );
}

if (function_exists('apache_get_modules')) {
    $modules = apache_get_modules();
    $hasRewrite = in_array('mod_rewrite', $modules, true);
    $hasHeaders = in_array('mod_headers', $modules, true);

    $serverChecks[] = hb_check(
        'Apache mod_rewrite',
        $hasRewrite ? 'ok' : 'fail',
        $hasRewrite ? 'aktiv' : 'nicht gefunden',
        'Erforderlich',
        'Wird für den Slim-4-Front-Controller, Dotfile-Sperre und Authorization-Header benötigt.'
    );
    $serverChecks[] = hb_check(
        'Apache mod_headers',
        $hasHeaders ? 'ok' : 'warn',
        $hasHeaders ? 'aktiv' : 'nicht gefunden',
        'Empfohlen',
        'Setzt Sicherheitsheader für statische Assets und entfernt X-Powered-By.'
    );
} else {
    $serverChecks[] = hb_check(
        'Apache-Module (mod_rewrite, mod_headers)',
        'info',
        'Unter ' . PHP_SAPI . ' via PHP nicht direkt abfragbar',
        'Auf Apache/World4You i. d. R. aktiv',
        'Wird automatisch verifiziert, sobald public/.htaccess hochgeladen ist (siehe Go-Live-Checkliste Abschnitt 9).'
    );
}

$tmpDir = sys_get_temp_dir();
$tmpWritable = $tmpDir !== '' && is_writable($tmpDir);
$serverChecks[] = hb_check(
    'Temporäres Systemverzeichnis (sys_get_temp_dir)',
    $tmpWritable ? 'ok' : 'warn',
    $tmpWritable ? 'beschreibbar' : 'nicht beschreibbar',
    'Beschreibbar',
    'Wird von PHP für Datei-Uploads (.hbbak) benötigt. Produktiv müssen zusätzlich var/cache und var/log beschreibbar sein.'
);

$currentDirWritable = is_writable(__DIR__);
$serverChecks[] = hb_check(
    'Schreibrechte im aktuellen Verzeichnis',
    'info',
    $currentDirWritable ? 'beschreibbar' : 'nur lesbar',
    'Info (var/cache & var/log müssen beschreibbar sein)',
    'Im Produktivbetrieb benötigt PHP Schreibrechte ausschließlich in var/cache/ und var/log/ (außerhalb von public/).'
);

// =============================================================================
// Zusammenfassung berechnen
// =============================================================================
$sections = [
    [
        'title' => '1. PHP-Laufzeit & Systembasis',
        'subtitle' => 'Grundlegende Laufzeitvoraussetzungen auf dem Ziel-Webspace.',
        'checks' => $runtimeChecks,
    ],
    [
        'title' => '2. PHP-Erweiterungen',
        'subtitle' => 'Alle in composer.json sowie für MySQL, TLS, WebAuthn und .hbbak-Backups benötigten Extensions.',
        'checks' => $extensionChecks,
    ],
    [
        'title' => '3. Kryptografie- & Laufzeit-Selbsttests',
        'subtitle' => 'Echte Funktionstests (Argon2id, libsodium AEAD, zlib-Streaming, TLS-Sockets, cURL-SSL, disable_functions).',
        'checks' => $selftestChecks,
    ],
    [
        'title' => '4. PHP-Konfiguration (php.ini) & ASVS-Härtung',
        'subtitle' => 'Speicher-, Zeit-, Upload- und Sicherheitsvorgaben nach OWASP ASVS 5.0.0 Level 2.',
        'checks' => $iniChecks,
    ],
    [
        'title' => '5. Webserver, HTTPS & Berechtigungen',
        'subtitle' => 'Transportverschlüsselung, Apache-Hinweise und Verzeichnisrechte.',
        'checks' => $serverChecks,
    ],
];

$counts = ['ok' => 0, 'warn' => 0, 'fail' => 0, 'info' => 0];
foreach ($sections as $section) {
    foreach ($section['checks'] as $item) {
        if (isset($counts[$item['status']])) {
            $counts[$item['status']]++;
        }
    }
}

if ($counts['fail'] > 0) {
    $overallStatus = 'fail';
    $overallHeadline = 'Voraussetzungen noch nicht vollständig erfüllt';
    $overallText = 'Mindestens eine Pflichtprüfung ist fehlgeschlagen. Bitte die rot markierten Punkte im Hosting-Panel (z. B. World4You PHP-Einstellungen) beheben und diese Seite erneut laden.';
} elseif ($counts['warn'] > 0) {
    $overallStatus = 'warn';
    $overallHeadline = 'Grundsätzlich bereit – mit Optimierungshinweisen';
    $overallText = 'Alle Pflichtvoraussetzungen sind erfüllt. Prüfe die gelb markierten Empfehlungen (z. B. memory_limit, upload_max_filesize, display_errors oder HTTPS).';
} else {
    $overallStatus = 'ok';
    $overallHeadline = 'Webspace bereit für Heartbeat Monitoring';
    $overallText = 'Alle geprüften Pflicht- und Empfehlungspunkte wurden erfolgreich bestanden. Du kannst jetzt das Release-Paket hochladen und diese Diagnose-Datei anschließend löschen.';
}

$statusLabels = [
    'ok' => 'OK',
    'warn' => 'HINWEIS',
    'fail' => 'FEHLER',
    'info' => 'INFO',
];
?>
<!DOCTYPE html>
<html lang="de">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <meta name="robots" content="noindex, nofollow, noarchive">
    <title>Pre-Flight-Check – Heartbeat Monitoring</title>
    <style nonce="<?= hb_escape($cspNonce) ?>">
        :root {
            --bg: #f4f6f9;
            --surface: #ffffff;
            --surface-muted: #f8fafc;
            --border: #e2e8f0;
            --text: #0f172a;
            --text-muted: #475569;
            --ok-bg: #dcfce7;
            --ok-fg: #166534;
            --ok-border: #86efac;
            --warn-bg: #fef3c7;
            --warn-fg: #92400e;
            --warn-border: #fcd34d;
            --fail-bg: #fee2e2;
            --fail-fg: #991b1b;
            --fail-border: #fca5a5;
            --info-bg: #e0f2fe;
            --info-fg: #075985;
            --info-border: #7dd3fc;
            --shadow: 0 1px 3px rgba(15, 23, 42, 0.08), 0 1px 2px rgba(15, 23, 42, 0.04);
        }

        @media (prefers-color-scheme: dark) {
            :root {
                --bg: #0b1120;
                --surface: #111827;
                --surface-muted: #1e293b;
                --border: #334155;
                --text: #f1f5f9;
                --text-muted: #94a3b8;
                --ok-bg: #052e16;
                --ok-fg: #86efac;
                --ok-border: #166534;
                --warn-bg: #451a03;
                --warn-fg: #fcd34d;
                --warn-border: #92400e;
                --fail-bg: #450a0a;
                --fail-fg: #fca5a5;
                --fail-border: #991b1b;
                --info-bg: #082f49;
                --info-fg: #7dd3fc;
                --info-border: #075985;
                --shadow: 0 1px 3px rgba(0, 0, 0, 0.4);
            }
        }

        * { box-sizing: border-box; }

        body {
            margin: 0;
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
            background: var(--bg);
            color: var(--text);
            line-height: 1.5;
            padding: 1.5rem 1rem 3rem;
        }

        .container {
            max-width: 1080px;
            margin: 0 auto;
        }

        .header {
            display: flex;
            flex-wrap: wrap;
            justify-content: space-between;
            align-items: baseline;
            gap: 0.75rem;
            margin-bottom: 1.25rem;
        }

        .header h1 {
            margin: 0;
            font-size: 1.65rem;
            letter-spacing: -0.02em;
        }

        .header .meta {
            font-size: 0.875rem;
            color: var(--text-muted);
        }

        .alert {
            border-radius: 0.75rem;
            padding: 1rem 1.25rem;
            margin-bottom: 1.25rem;
            border: 1px solid var(--border);
            box-shadow: var(--shadow);
        }

        .alert-security {
            background: var(--warn-bg);
            color: var(--warn-fg);
            border-color: var(--warn-border);
        }

        .alert-security strong {
            display: block;
            margin-bottom: 0.25rem;
        }

        .summary-banner {
            background: var(--surface);
            border-radius: 0.75rem;
            padding: 1.25rem 1.5rem;
            border: 1px solid var(--border);
            border-left-width: 6px;
            box-shadow: var(--shadow);
            margin-bottom: 1.25rem;
        }

        .summary-banner.status-ok { border-left-color: #16a34a; }
        .summary-banner.status-warn { border-left-color: #d97706; }
        .summary-banner.status-fail { border-left-color: #dc2626; }

        .summary-banner h2 {
            margin: 0 0 0.35rem;
            font-size: 1.25rem;
        }

        .summary-banner p {
            margin: 0;
            color: var(--text-muted);
        }

        .kpi-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
            gap: 0.85rem;
            margin-bottom: 1.75rem;
        }

        .kpi-card {
            background: var(--surface);
            border: 1px solid var(--border);
            border-radius: 0.75rem;
            padding: 0.9rem 1.1rem;
            box-shadow: var(--shadow);
        }

        .kpi-card .label {
            font-size: 0.78rem;
            text-transform: uppercase;
            letter-spacing: 0.05em;
            color: var(--text-muted);
            font-weight: 600;
        }

        .kpi-card .value {
            font-size: 1.75rem;
            font-weight: 700;
            margin-top: 0.2rem;
        }

        .kpi-ok .value { color: var(--ok-fg); }
        .kpi-warn .value { color: var(--warn-fg); }
        .kpi-fail .value { color: var(--fail-fg); }
        .kpi-info .value { color: var(--info-fg); }

        .section {
            background: var(--surface);
            border: 1px solid var(--border);
            border-radius: 0.75rem;
            margin-bottom: 1.25rem;
            overflow: hidden;
            box-shadow: var(--shadow);
        }

        .section-head {
            padding: 1rem 1.25rem;
            background: var(--surface-muted);
            border-bottom: 1px solid var(--border);
        }

        .section-head h3 {
            margin: 0;
            font-size: 1.05rem;
        }

        .section-head p {
            margin: 0.2rem 0 0;
            font-size: 0.86rem;
            color: var(--text-muted);
        }

        .table-wrap {
            overflow-x: auto;
        }

        table {
            width: 100%;
            border-collapse: collapse;
            font-size: 0.9rem;
        }

        th, td {
            padding: 0.7rem 1rem;
            text-align: left;
            border-bottom: 1px solid var(--border);
            vertical-align: top;
        }

        tr:last-child td {
            border-bottom: none;
        }

        th {
            font-size: 0.76rem;
            text-transform: uppercase;
            letter-spacing: 0.04em;
            color: var(--text-muted);
            background: var(--surface);
        }

        .col-check { width: 24%; font-weight: 600; }
        .col-status { width: 11%; white-space: nowrap; }
        .col-actual { width: 22%; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.83rem; }
        .col-req { width: 17%; font-size: 0.85rem; color: var(--text-muted); }
        .col-note { width: 26%; font-size: 0.85rem; color: var(--text-muted); }

        .badge {
            display: inline-block;
            padding: 0.2rem 0.55rem;
            border-radius: 999px;
            font-size: 0.73rem;
            font-weight: 700;
            letter-spacing: 0.04em;
            border: 1px solid transparent;
        }

        .badge-ok { background: var(--ok-bg); color: var(--ok-fg); border-color: var(--ok-border); }
        .badge-warn { background: var(--warn-bg); color: var(--warn-fg); border-color: var(--warn-border); }
        .badge-fail { background: var(--fail-bg); color: var(--fail-fg); border-color: var(--fail-border); }
        .badge-info { background: var(--info-bg); color: var(--info-fg); border-color: var(--info-border); }

        .footer {
            margin-top: 1.5rem;
            font-size: 0.82rem;
            color: var(--text-muted);
            text-align: center;
        }

        code {
            font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
            font-size: 0.86em;
        }
    </style>
</head>
<body>
<main class="container">
    <header class="header">
        <h1>Heartbeat Monitoring – Webspace Pre-Flight-Check</h1>
        <div class="meta">Geprüft am <?= hb_escape($utcNow) ?> · PHP <?= hb_escape(PHP_VERSION) ?></div>
    </header>

    <div class="alert alert-security" role="alert">
        <strong>Sicherheitshinweis (OWASP ASVS 5.0.0 V13.4.2 / V13.4.5):</strong>
        Diese Pre-Flight-<code>index.php</code> ist ausschließlich für den einmaligen Vorab-Test des Webspaces gedacht.
        Lösche sie nach der Prüfung unbedingt wieder vom Server bzw. ersetze sie durch das gehärtete Release-Paket aus
        <code>scripts/build-release.ps1</code>.
    </div>

    <section class="summary-banner status-<?= hb_escape($overallStatus) ?>" aria-live="polite">
        <h2><?= hb_escape($overallHeadline) ?></h2>
        <p><?= hb_escape($overallText) ?></p>
    </section>

    <section class="kpi-grid" aria-label="Prüfungs-Zusammenfassung">
        <div class="kpi-card kpi-ok">
            <div class="label">Bestanden</div>
            <div class="value"><?= $counts['ok'] ?></div>
        </div>
        <div class="kpi-card kpi-warn">
            <div class="label">Hinweise</div>
            <div class="value"><?= $counts['warn'] ?></div>
        </div>
        <div class="kpi-card kpi-fail">
            <div class="label">Fehler</div>
            <div class="value"><?= $counts['fail'] ?></div>
        </div>
        <div class="kpi-card kpi-info">
            <div class="label">Informationen</div>
            <div class="value"><?= $counts['info'] ?></div>
        </div>
    </section>

    <?php foreach ($sections as $section): ?>
        <section class="section">
            <div class="section-head">
                <h3><?= hb_escape($section['title']) ?></h3>
                <p><?= hb_escape($section['subtitle']) ?></p>
            </div>
            <div class="table-wrap">
                <table>
                    <thead>
                    <tr>
                        <th class="col-check">Prüfpunkt</th>
                        <th class="col-status">Status</th>
                        <th class="col-actual">Aktueller Wert</th>
                        <th class="col-req">Anforderung</th>
                        <th class="col-note">Hinweis</th>
                    </tr>
                    </thead>
                    <tbody>
                    <?php foreach ($section['checks'] as $item): ?>
                        <tr>
                            <td class="col-check"><?= hb_escape($item['name']) ?></td>
                            <td class="col-status">
                                <span class="badge badge-<?= hb_escape($item['status']) ?>">
                                    <?= hb_escape($statusLabels[$item['status']] ?? strtoupper($item['status'])) ?>
                                </span>
                            </td>
                            <td class="col-actual"><?= hb_escape($item['actual']) ?></td>
                            <td class="col-req"><?= hb_escape($item['required']) ?></td>
                            <td class="col-note"><?= hb_escape($item['note']) ?></td>
                        </tr>
                    <?php endforeach; ?>
                    </tbody>
                </table>
            </div>
        </section>
    <?php endforeach; ?>

    <footer class="footer">
        Heartbeat Monitoring Pre-Flight-Diagnose · Datenminimiert (kein <code>phpinfo()</code>, keine Umgebungsvariablen, keine externen Ressourcen)
    </footer>
</main>
</body>
</html>
