<?php

declare(strict_types=1);

use App\Bootstrap\ApplicationFactory;
use App\Config\BootstrapConfig;

require dirname(__DIR__) . '/vendor/autoload.php';

// Alle Zeitstempel in MySQL/Doctrine (`DATETIME_IMMUTABLE`) und Logs sind strikt UTC (B-006).
date_default_timezone_set('UTC');

// OWASP ASVS V13.4.2 / Information-Leakage-Schutz: PHP-Versionsheader entfernen.
if (function_exists('header_remove')) {
    header_remove('X-Powered-By');
}

$bootstrapFile = dirname(__DIR__) . '/config/bootstrap.php';
if (!is_file($bootstrapFile)) {
    http_response_code(503);
    header('Content-Type: text/plain; charset=UTF-8');
    header('X-Content-Type-Options: nosniff');
    header('Referrer-Policy: no-referrer');
    header('Cache-Control: no-store, no-cache, must-revalidate');
    echo 'Anwendung ist noch nicht konfiguriert.';
    exit;
}

/** @var mixed $rawConfig */
$rawConfig = require $bootstrapFile;
if (!is_array($rawConfig)) {
    http_response_code(500);
    header('Content-Type: text/plain; charset=UTF-8');
    header('X-Content-Type-Options: nosniff');
    header('Referrer-Policy: no-referrer');
    header('Cache-Control: no-store, no-cache, must-revalidate');
    echo 'Ungültige Systemkonfiguration.';
    exit;
}

$config = BootstrapConfig::fromArray($rawConfig);

// OWASP ASVS V13.4.2: Fehlerausgabe im Browser strikt unterbinden, wenn Debug aus ist.
ini_set('display_errors', $config->debug ? '1' : '0');
ini_set('display_startup_errors', $config->debug ? '1' : '0');
error_reporting(E_ALL);

$app = ApplicationFactory::create($config);
$app->run();
