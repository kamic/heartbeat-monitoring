<?php

declare(strict_types=1);

/**
 * Isolierter PHP-Dev-Server-Router für `scripts/verify-backup.sh --serve` (E-016).
 *
 * Startet die wiederhergestellte Backup-Instanz direkt gegen die temporäre
 * SQLite-Datenbank (`HM_VERIFY_BOOTSTRAP_FILE`), ohne `config/bootstrap.php`
 * oder `var/dev.sqlite` des Projekts anzutasten.
 */

use App\Bootstrap\ApplicationFactory;
use App\Config\BootstrapConfig;

if (PHP_SAPI !== 'cli-server') {
    http_response_code(403);
    header('Content-Type: text/plain; charset=UTF-8');
    echo 'Nur für den lokalen PHP-Entwicklungsserver bestimmt.';
    exit;
}

$publicDir = realpath(dirname(__DIR__) . '/public');
if ($publicDir === false) {
    http_response_code(500);
    header('Content-Type: text/plain; charset=UTF-8');
    echo 'public/-Verzeichnis nicht gefunden.';
    exit;
}

$requestUri = isset($_SERVER['REQUEST_URI']) && is_string($_SERVER['REQUEST_URI'])
    ? $_SERVER['REQUEST_URI']
    : '/';

$rawPath = parse_url($requestUri, PHP_URL_PATH);
$path = is_string($rawPath) ? rawurldecode($rawPath) : '/';

if (preg_match('#(^|/)\.#', $path) === 1) {
    http_response_code(404);
    header('Content-Type: text/plain; charset=UTF-8');
    echo 'Not Found';
    exit;
}

if ($path !== '/' && $path !== '') {
    $candidate = realpath($publicDir . DIRECTORY_SEPARATOR . ltrim($path, '/'));
    $publicPrefix = rtrim($publicDir, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR;

    if (
        $candidate !== false
        && str_starts_with($candidate, $publicPrefix)
        && is_file($candidate)
        && !str_ends_with(strtolower($candidate), '.php')
    ) {
        return false;
    }
}

$bootstrapFile = getenv('HM_VERIFY_BOOTSTRAP_FILE');
if (!is_string($bootstrapFile) || $bootstrapFile === '' || !is_file($bootstrapFile)) {
    http_response_code(503);
    header('Content-Type: text/plain; charset=UTF-8');
    echo 'Temporäre Backup-Verify-Konfiguration nicht gefunden.';
    exit;
}

require dirname(__DIR__) . '/vendor/autoload.php';
date_default_timezone_set('UTC');

if (function_exists('header_remove')) {
    header_remove('X-Powered-By');
}

/** @var mixed $rawConfig */
$rawConfig = require $bootstrapFile;
if (!is_array($rawConfig)) {
    http_response_code(500);
    header('Content-Type: text/plain; charset=UTF-8');
    echo 'Ungültige Verify-Konfiguration.';
    exit;
}

$config = BootstrapConfig::fromArray($rawConfig);
ini_set('display_errors', '0');
ini_set('display_startup_errors', '0');
error_reporting(E_ALL);

$app = ApplicationFactory::create($config);
$app->run();
