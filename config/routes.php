<?php

declare(strict_types=1);

use App\Http\Controller\AuthController;
use App\Http\Controller\SetupController;
use App\Http\Middleware\CsrfMiddleware;
use App\Http\Middleware\RequireAuthMiddleware;
use App\Http\Middleware\SessionMiddleware;
use Psr\Container\ContainerInterface;
use Slim\App;
use Slim\Routing\RouteCollectorProxy;

/**
 * Zentrale Routen-Registrierung der Slim-4-Anwendung.
 *
 * Host-Trennung zwischen UI- und Ping-/Cron-Subdomain wird vorgelagert durch
 * `HostIsolationMiddleware` erzwungen (ADR-03 / ASVS V3.5.4).
 *
 * @param App<ContainerInterface> $app
 */
return static function (App $app): void {
    // UI-Routengruppe mit gehärteter Session- & CSRF-Middleware (LIFO: Session läuft vor CSRF)
    // Hinweis: Slim 4 bindet den DI-Container an Group-Closures, daher bewusst nicht `static`.
    $app->group('', function (RouteCollectorProxy $ui): void {
        // Erst-Setup-Assistent (T2.3) – sperrt sich nach Anlage des ersten Admins dauerhaft mit 404.
        $ui->get('/setup', [SetupController::class, 'show']);
        $ui->post('/setup', [SetupController::class, 'submit']);

        // Öffentliche Login- & 2FA-Verifikationsrouten (T2.4)
        $ui->get('/login', [AuthController::class, 'showLogin']);
        $ui->post('/login', [AuthController::class, 'login']);
        $ui->get('/login/mfa', [AuthController::class, 'showMfaVerify']);
        $ui->post('/login/mfa', [AuthController::class, 'verifyMfa']);

        // Authentifizierte UI-Routen (inkl. zwingendem Erst-MFA-Onboarding & Logout)
        $ui->group('', function (RouteCollectorProxy $auth): void {
            $auth->post('/logout', [AuthController::class, 'logout']);
            $auth->get('/mfa/setup', [AuthController::class, 'showMfaSetup']);
            $auth->post('/mfa/setup/totp', [AuthController::class, 'completeTotpSetup']);
        })->add(RequireAuthMiddleware::class);
    })
        ->add(CsrfMiddleware::class)
        ->add(SessionMiddleware::class);
};
