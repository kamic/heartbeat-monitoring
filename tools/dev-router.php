<?php

declare(strict_types=1);

/**
 * Lokaler Dev-Router für PHP's Built-in-Webserver (`php -S`) in WSL.
 *
 * Stellt sicher, dass statische Assets unter `public/` (CSS, JS, SVG-Sprite, Favicon)
 * direkt ausgeliefert werden, Dotfiles blockiert bleiben und alle Anwendungsrouten
 * an den Slim-4-Front-Controller (`public/index.php`) weitergeleitet werden.
 *
 * Wird über `scripts/dev-up.sh` gestartet und durch `scripts/build-release.ps1`
 * automatisch vom Produktions-Release ausgeschlossen.
 */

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

// Dotfiles (z. B. /.htaccess, /.env) auch im lokalen Dev-Server sperren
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

require $publicDir . DIRECTORY_SEPARATOR . 'index.php';
