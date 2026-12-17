<?php

declare(strict_types=1);

use App\Http\Controller\AccountController;
use App\Http\Controller\AdminAuditLogController;
use App\Http\Controller\AdminBackupController;
use App\Http\Controller\AdminSettingsController;
use App\Http\Controller\AdminSystemUpdateController;
use App\Http\Controller\AdminUserController;
use App\Http\Controller\AuthController;
use App\Http\Controller\CronController;
use App\Http\Controller\DashboardController;
use App\Http\Controller\DeployMaintenanceController;
use App\Http\Controller\DeviceController;
use App\Http\Controller\HeartbeatPingController;
use App\Http\Controller\HelpController;
use App\Http\Controller\LocationController;
use App\Http\Controller\MetricRuleController;
use App\Http\Controller\NotificationChannelController;
use App\Http\Controller\PasskeyController;
use App\Http\Controller\ScheduleController;
use App\Http\Controller\SetupController;
use App\Http\Middleware\CsrfMiddleware;
use App\Http\Middleware\JsonBodyParsingMiddleware;
use App\Http\Middleware\RequireAdminMiddleware;
use App\Http\Middleware\RequireAuthMiddleware;
use App\Http\Middleware\RequireRecentAuthMiddleware;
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
    // Zustandslose Maschinen-zu-Maschinen Heartbeat-Endpunkte (ohne Session/CSRF, Ping-Subdomain, ADR-03 / ADR-07)
    // Adapter 1 – Healthchecks.io (T4.2)
    $app->map(['GET', 'POST', 'HEAD'], '/ping', [HeartbeatPingController::class, 'healthchecks']);
    $app->map(['GET', 'POST', 'HEAD'], '/ping/{seg1}', [HeartbeatPingController::class, 'healthchecks']);
    $app->map(['GET', 'POST', 'HEAD'], '/ping/{seg1}/{seg2}', [HeartbeatPingController::class, 'healthchecks']);
    $app->map(['GET', 'POST', 'HEAD'], '/ping/{seg1}/{seg2}/{seg3}', [HeartbeatPingController::class, 'healthchecks']);

    // Adapter 2 – Uptime Kuma Push (T4.3)
    $app->map(['GET', 'POST'], '/api/push', [HeartbeatPingController::class, 'uptimeKuma']);
    $app->map(['GET', 'POST'], '/api/push/{token}', [HeartbeatPingController::class, 'uptimeKuma']);

    // Adapter 3 – Eigener Custom-JSON-Metrik-Endpunkt (T4.4)
    $app->post('/api/v1/heartbeat', [HeartbeatPingController::class, 'customApi']);
    $app->post('/api/v1/heartbeat/{token}', [HeartbeatPingController::class, 'customApi']);

    // Adapter 4 – Generischer Webhook (T4.5)
    $app->map(['GET', 'POST'], '/webhook', [HeartbeatPingController::class, 'webhook']);
    $app->map(['GET', 'POST'], '/webhook/{token}', [HeartbeatPingController::class, 'webhook']);

    // Externer Cron-Endpunkt (T5.5, ADR-03 / ADR-11): nur POST, Bearer-Auth, keine Session/CSRF
    $app->post('/cron/run', [CronController::class, 'run']);

    // SFTP-autorisierter Einmal-Token-DB-Wartungsendpunkt (E-006): im Normalbetrieb HTTP 404
    $app->post('/cron/deploy-db', [DeployMaintenanceController::class, 'handle']);

    // UI-Routengruppe mit gehärteter Session- & CSRF-Middleware (LIFO: Session läuft vor CSRF)
    // Hinweis: Slim 4 bindet den DI-Container an Group-Closures, daher bewusst nicht `static`.
    $app->group('', function (RouteCollectorProxy $ui): void {
        // Erst-Setup-Assistent (T2.3) & Host-Umzugs-Restore (T6.7) – sperrt sich nach Abschluss dauerhaft mit 404.
        $ui->get('/setup', [SetupController::class, 'show']);
        $ui->post('/setup', [SetupController::class, 'submit']);
        $ui->post('/setup/restore', [SetupController::class, 'restore']);

        // Öffentliche Login- & 2FA-Verifikationsrouten (T2.4 + T2.5 Passkeys)
        $ui->get('/login', [AuthController::class, 'showLogin']);
        $ui->post('/login', [AuthController::class, 'login']);
        $ui->get('/login/mfa', [AuthController::class, 'showMfaVerify']);
        $ui->post('/login/mfa', [AuthController::class, 'verifyMfa']);
        $ui->post('/login/passkey/options', [PasskeyController::class, 'beginDiscoverableLogin']);
        $ui->post('/login/passkey/verify', [PasskeyController::class, 'completeDiscoverableLogin']);
        $ui->post('/login/mfa/passkey/options', [PasskeyController::class, 'beginSecondFactor']);
        $ui->post('/login/mfa/passkey/verify', [PasskeyController::class, 'completeSecondFactor']);

        // OAuth2-Callback für Cloud-Backups (B-014): liegt vor RequireAuthMiddleware für SameSite=Strict-Hop,
        // prüft nach dem Same-Site-Hop intern strikt Session, MFA & Admin-Rolle.
        $ui->get('/admin/backup/cloud/oauth/{provider:(?:google_drive|dropbox)}/callback', [AdminBackupController::class, 'handleCloudOAuthCallback']);

        // Authentifizierte UI-Routen (inkl. zwingendem Erst-MFA-Onboarding, Re-Auth & Logout)
        $ui->group('', function (RouteCollectorProxy $auth): void {
            // Zentrales Übersichts-Dashboard (T6.2)
            $auth->get('/', [DashboardController::class, 'index']);

            $auth->post('/logout', [AuthController::class, 'logout']);
            $auth->get('/reauth', [AuthController::class, 'showReauth']);
            $auth->post('/reauth', [AuthController::class, 'reauth']);
            $auth->get('/mfa/setup', [AuthController::class, 'showMfaSetup']);
            $auth->post('/mfa/setup/totp', [AuthController::class, 'completeTotpSetup']);

            // Passkey-Registrierung (auch während MFA-Onboarding zulässig)
            $auth->post('/passkeys/register/options', [PasskeyController::class, 'beginRegistration']);
            $auth->post('/passkeys/register/verify', [PasskeyController::class, 'completeRegistration']);

            // Passkey-Löschung erfordert frische Re-Authentifizierung (< 10 Min, ASVS V7.5.1)
            $auth->delete('/passkeys/{id:[0-9]+}', [PasskeyController::class, 'delete'])
                ->add(RequireRecentAuthMiddleware::class);
            $auth->post('/passkeys/{id:[0-9]+}/delete', [PasskeyController::class, 'delete'])
                ->add(RequireRecentAuthMiddleware::class);

            // Konto-Selbstverwaltung & eigene Alarmierungskanäle (T2.6 / T6.5)
            $auth->get('/account', [AccountController::class, 'show']);
            $auth->get('/account/sessions', [AccountController::class, 'listSessions']);
            $auth->post('/account/notifications', [AccountController::class, 'updateNotifications']);
            $auth->post('/account/password', [AccountController::class, 'changePassword'])
                ->add(RequireRecentAuthMiddleware::class);
            $auth->post('/account/email', [AccountController::class, 'changeEmail'])
                ->add(RequireRecentAuthMiddleware::class);
            $auth->post('/account/mfa/totp/disable', [AccountController::class, 'disableTotp'])
                ->add(RequireRecentAuthMiddleware::class);
            $auth->post('/account/sessions/{id:[0-9a-f]{64}}/revoke', [AccountController::class, 'revokeSession'])
                ->add(RequireRecentAuthMiddleware::class);
            $auth->post('/account/sessions/revoke-others', [AccountController::class, 'revokeOtherSessions'])
                ->add(RequireRecentAuthMiddleware::class);

            $auth->get('/account/channels', [NotificationChannelController::class, 'listChannels']);
            $auth->post('/account/channels', [NotificationChannelController::class, 'createChannel']);
            $auth->post('/account/channels/{id:[0-9]+}', [NotificationChannelController::class, 'updateChannel']);
            $auth->post('/account/channels/{id:[0-9]+}/delete', [NotificationChannelController::class, 'deleteChannel']);
            $auth->post('/account/channels/{id:[0-9]+}/test', [NotificationChannelController::class, 'testChannel']);

            // Standorte (T3.1 / T6.2 / T6.4): Lesen für Admin & Viewer (IDOR-/BOPLA-geschützt), Schreiben & Formulare nur Admin
            $auth->get('/locations', [LocationController::class, 'listLocations']);
            $auth->get('/locations/new', [LocationController::class, 'showCreateForm'])
                ->add(RequireAdminMiddleware::class);
            $auth->get('/locations/{id:[0-9]+}', [LocationController::class, 'getLocation']);
            $auth->get('/locations/{id:[0-9]+}/edit', [LocationController::class, 'showEditForm'])
                ->add(RequireAdminMiddleware::class);
            $auth->post('/locations', [LocationController::class, 'createLocation'])
                ->add(RequireAdminMiddleware::class);
            $auth->post('/locations/{id:[0-9]+}', [LocationController::class, 'updateLocation'])
                ->add(RequireAdminMiddleware::class);
            $auth->post('/locations/{id:[0-9]+}/rotate-key', [LocationController::class, 'rotatePingKey'])
                ->add(RequireAdminMiddleware::class);
            $auth->post('/locations/{id:[0-9]+}/pause', [LocationController::class, 'setPause'])
                ->add(RequireAdminMiddleware::class);
            $auth->post('/locations/{id:[0-9]+}/delete', [LocationController::class, 'deleteLocation'])
                ->add(RequireAdminMiddleware::class);

            // Geräte / Checks (T3.3 / T6.3 / T6.4): Lesen für Admin & Viewer (IDOR-/BOPLA-geschützt), Schreiben & Formulare nur Admin
            $auth->get('/devices', [DeviceController::class, 'listDevices']);
            $auth->get('/devices/new', [DeviceController::class, 'showCreateForm'])
                ->add(RequireAdminMiddleware::class);
            $auth->get('/devices/{id:[0-9]+}', [DeviceController::class, 'getDevice']);
            $auth->get('/devices/{id:[0-9]+}/metrics', [DeviceController::class, 'getDeviceMetrics']);
            $auth->post('/devices/{id:[0-9]+}/metrics/display', [DeviceController::class, 'updateMetricDisplayConfig'])
                ->add(RequireAdminMiddleware::class);
            $auth->get('/devices/{id:[0-9]+}/edit', [DeviceController::class, 'showEditForm'])
                ->add(RequireAdminMiddleware::class);
            $auth->post('/devices/suggest-slug', [DeviceController::class, 'suggestSlug'])
                ->add(RequireAdminMiddleware::class);
            $auth->post('/devices', [DeviceController::class, 'createDevice'])
                ->add(RequireAdminMiddleware::class);
            $auth->post('/devices/{id:[0-9]+}', [DeviceController::class, 'updateDevice'])
                ->add(RequireAdminMiddleware::class);
            $auth->post('/devices/{id:[0-9]+}/rotate-token', [DeviceController::class, 'rotatePingToken'])
                ->add(RequireAdminMiddleware::class);
            $auth->post('/devices/{id:[0-9]+}/test-ping', [DeviceController::class, 'sendTestPing'])
                ->add(RequireAdminMiddleware::class);
            $auth->post('/devices/{id:[0-9]+}/pause', [DeviceController::class, 'setPause'])
                ->add(RequireAdminMiddleware::class);
            $auth->post('/devices/{id:[0-9]+}/delete', [DeviceController::class, 'deleteDevice'])
                ->add(RequireAdminMiddleware::class);

            // Metrik-Schwellwertregeln pro Gerät (T3.4): Lesen IDOR-geschützt, Schreiben nur Admin
            $auth->get('/devices/{deviceId:[0-9]+}/metric-rules', [MetricRuleController::class, 'listRules']);
            $auth->post('/devices/{deviceId:[0-9]+}/metric-rules', [MetricRuleController::class, 'createRule'])
                ->add(RequireAdminMiddleware::class);
            $auth->post('/devices/{deviceId:[0-9]+}/metric-rules/{ruleId:[0-9]+}', [MetricRuleController::class, 'updateRule'])
                ->add(RequireAdminMiddleware::class);
            $auth->post('/devices/{deviceId:[0-9]+}/metric-rules/{ruleId:[0-9]+}/toggle', [MetricRuleController::class, 'toggleRule'])
                ->add(RequireAdminMiddleware::class);
            $auth->post('/devices/{deviceId:[0-9]+}/metric-rules/{ruleId:[0-9]+}/delete', [MetricRuleController::class, 'deleteRule'])
                ->add(RequireAdminMiddleware::class);

            // Zeitplan- & Cron-Vorschau / Cheatsheet (T3.2 / T6.4)
            $auth->get('/schedule/cheatsheet', [ScheduleController::class, 'cheatsheet']);
            $auth->post('/schedule/preview', [ScheduleController::class, 'previewCron']);

            // Integrierte Hilfeseiten (T6.6, ASVS V1.2.1 / V13.4.5: ausschließlich eingeloggt auf UI-Subdomain)
            $auth->get('/help', [HelpController::class, 'index']);
            $auth->get('/help/{section:[a-z0-9-]+}', [HelpController::class, 'showSection']);

            // Administrative Benutzer- & Session-Verwaltung (T2.6)
            $auth->group('/admin', function (RouteCollectorProxy $admin): void {
                $admin->get('/users', [AdminUserController::class, 'listUsers']);
                $admin->post('/users', [AdminUserController::class, 'createUser']);
                $admin->post('/users/{id:[0-9]+}', [AdminUserController::class, 'updateUser']);
                $admin->post('/users/{id:[0-9]+}/deactivate', [AdminUserController::class, 'deactivateUser']);
                $admin->post('/users/{id:[0-9]+}/delete', [AdminUserController::class, 'deleteUser']);
                $admin->post('/users/{id:[0-9]+}/sessions/revoke', [AdminUserController::class, 'revokeUserSessions']);
                $admin->post('/sessions/revoke-all', [AdminUserController::class, 'revokeAllSessionsGlobal'])
                    ->add(RequireRecentAuthMiddleware::class);

                // Admin-exklusive Systemeinstellungen, Endpunkt-Toggles, SMTP/IMAP/Watchdog & Cron-Rotation (T6.5)
                $admin->get('/settings', [AdminSettingsController::class, 'show']);
                $admin->post('/settings', [AdminSettingsController::class, 'save']);
                $admin->post('/settings/test-smtp', [AdminSettingsController::class, 'testSmtp']);
                $admin->post('/settings/test-imap', [AdminSettingsController::class, 'testImap']);
                $admin->post('/settings/test-watchdog', [AdminSettingsController::class, 'testWatchdog']);
                $admin->post('/settings/rotate-cron-token', [AdminSettingsController::class, 'rotateCronToken'])
                    ->add(RequireRecentAuthMiddleware::class);

                // Admin-exklusive Komponenten-Update- & CVE-Erinnerungen (ADR-14 / T5.6 / T6.5)
                $admin->get('/system-updates', [AdminSystemUpdateController::class, 'listUpdates']);
                $admin->post('/system-updates/check', [AdminSystemUpdateController::class, 'checkNow']);
                $admin->post('/system-updates/settings', [AdminSystemUpdateController::class, 'updateSettings']);
                $admin->post('/system-updates/{id:[0-9]+}/acknowledge', [AdminSystemUpdateController::class, 'acknowledge']);

                // Admin-exklusives schreibgeschütztes Sicherheits-Audit-Log (T6.5)
                $admin->get('/audit-log', [AdminAuditLogController::class, 'index']);

                // Admin-exklusives Pure-PHP-Backup & -Restore (T6.7, ASVS V5.1.1–V5.4.2 / V7.5.1 / V11.3.2–V11.4.4)
                $admin->get('/backup', [AdminBackupController::class, 'show']);
                $admin->post('/backup/export', [AdminBackupController::class, 'exportEncrypted'])
                    ->add(RequireRecentAuthMiddleware::class);
                $admin->post('/backup/export-sql', [AdminBackupController::class, 'exportSql'])
                    ->add(RequireRecentAuthMiddleware::class);
                $admin->post('/backup/restore', [AdminBackupController::class, 'restore'])
                    ->add(RequireRecentAuthMiddleware::class);

                // Automatisierte Multi-Cloud-Backups (E-017)
                $admin->post('/backup/cloud/settings', [AdminBackupController::class, 'saveCloudSettings'])
                    ->add(RequireRecentAuthMiddleware::class);
                $admin->post('/backup/cloud/targets', [AdminBackupController::class, 'saveCloudTarget'])
                    ->add(RequireRecentAuthMiddleware::class);
                $admin->post('/backup/cloud/targets/{id:[0-9]+}', [AdminBackupController::class, 'saveCloudTarget'])
                    ->add(RequireRecentAuthMiddleware::class);
                $admin->post('/backup/cloud/targets/{id:[0-9]+}/test', [AdminBackupController::class, 'testCloudTarget']);
                $admin->post('/backup/cloud/targets/{id:[0-9]+}/delete', [AdminBackupController::class, 'deleteCloudTarget'])
                    ->add(RequireRecentAuthMiddleware::class);
                $admin->post('/backup/cloud/run', [AdminBackupController::class, 'runCloudBackup'])
                    ->add(RequireRecentAuthMiddleware::class);
                $admin->post('/backup/cloud/oauth/{provider:(?:google_drive|dropbox)}/start', [AdminBackupController::class, 'startCloudOAuth'])
                    ->add(RequireRecentAuthMiddleware::class);
            })->add(RequireAdminMiddleware::class);
        })->add(RequireAuthMiddleware::class);
    })
        ->add(JsonBodyParsingMiddleware::class)
        ->add(CsrfMiddleware::class)
        ->add(SessionMiddleware::class);
};
