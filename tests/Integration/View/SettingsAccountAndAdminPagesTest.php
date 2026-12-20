<?php

declare(strict_types=1);

namespace App\Tests\Integration\View;

use App\Application\Service\Notification\NotificationChannelInput;
use App\Application\Service\Notification\NotificationChannelService;
use App\Application\Service\SessionService;
use App\Application\Service\SettingsService;
use App\Bootstrap\ApplicationFactory;
use App\Domain\Entity\AppSetting;
use App\Domain\Entity\ComponentUpdate;
use App\Domain\Entity\Location;
use App\Domain\Entity\NotificationChannel;
use App\Domain\Entity\User;
use App\Domain\Enum\ComponentType;
use App\Domain\Enum\ComponentUpdateSeverity;
use App\Domain\Enum\ComponentUpdateType;
use App\Domain\Enum\NotificationChannelType;
use App\Domain\Enum\UserRole;
use App\Http\CookieHelper;
use App\Infrastructure\Crypto\PasswordService;
use App\Infrastructure\Persistence\MigrationRunnerFactory;
use App\Tests\Support\TestDatabaseFactory;
use DateTimeImmutable;
use DateTimeZone;
use Doctrine\DBAL\Connection;
use Doctrine\ORM\EntityManagerInterface;
use PHPUnit\Framework\TestCase;
use Psr\Container\ContainerInterface;
use Psr\Http\Message\ResponseInterface;
use Slim\App;
use Slim\Psr7\Factory\ServerRequestFactory;

/**
 * Deterministische HTTP-Integrationstests für T6.5:
 * Systemeinstellungen, System & Updates, Benutzerverwaltung, schreibgeschütztes Audit-Log,
 * Konto-Selbstverwaltung, aktive Sitzungen, Ruhezeiten & Alarmierungskanäle.
 *
 * Verifiziert OWASP ASVS 5.0.0:
 * - V3.5.1: CSRF-Schutz auf allen zustandsverändernden Formularen (403 ohne gültiges Token)
 * - V7.4.4 / V7.5.1: Frische Re-Authentifizierung (< 10 Min) für Cron-Token-Rotation & sensible Kontoaktionen
 * - V7.5.2: Einsicht & gezielter Widerruf eigener aktiver Sitzungen (IDOR-geschützt)
 * - V8.2.1 / V8.2.2: Strikte RBAC (`Viewer` -> 403 auf alle `/admin/*`-Seiten) & Eigentums-/Scope-Schutz
 * - V13.3.1 / V13.4.5: AEAD-Verschlüsselung & strikte HTML-Maskierung aller Secrets, keine System-/Update-Leaks für Viewer
 */
final class SettingsAccountAndAdminPagesTest extends TestCase
{
    public function testAdminSettingsEncryptsAndMasksSecretsPreservesOnEmptyAndRotatesCronTokenWithReauth(): void
    {
        $config = TestDatabaseFactory::createTestConfig(singleHostMode: false, requireHttps: true);
        $app = ApplicationFactory::create($config);
        $container = $app->getContainer();

        /** @var EntityManagerInterface $em */
        $em = $container->get(EntityManagerInterface::class);
        MigrationRunnerFactory::migrate($em, $config->rootPath . '/migrations', 'latest');

        /** @var SettingsService $settings */
        $settings = $container->get(SettingsService::class);
        $settings->seedDefaults();

        /** @var PasswordService $passwordService */
        $passwordService = $container->get(PasswordService::class);
        /** @var SessionService $sessionService */
        $sessionService = $container->get(SessionService::class);
        /** @var Connection $connection */
        $connection = $container->get(Connection::class);

        $now = new DateTimeImmutable('now', new DateTimeZone('UTC'));
        $admin = new User('admin_cfg', 'admin-cfg@example.test', $passwordService->hash('AdminCfgSecret#2026'), UserRole::Admin, $now);
        $admin->setMustSetupMfa(false, $now);
        $em->persist($admin);
        $em->flush();

        $adminSession = $sessionService->createSession($admin, '127.0.0.1', 'Admin Firefox', true, $now);

        // 1. GET /admin/settings rendert vollständiges Formular mit Hilfetexten
        $getRes = $this->sendHtml($app, 'GET', '/admin/settings', $adminSession->rawSessionToken, $adminSession->session->getCsrfToken());
        self::assertSame(200, $getRes->getStatusCode());
        $getHtml = (string) $getRes->getBody();
        self::assertStringContainsString('Systemeinstellungen', $getHtml);
        self::assertStringContainsString('Modulare Heartbeat-Endpunkte', $getHtml);
        self::assertStringContainsString('Outbound-Watchdog', $getHtml);

        // 2. POST /admin/settings ohne CSRF -> 403 (ASVS V3.5.1)
        $noCsrfRes = $this->sendHtml(
            $app,
            'POST',
            '/admin/settings',
            $adminSession->rawSessionToken,
            '',
            ['app_name' => 'Hack'],
            includeCsrf: false,
        );
        self::assertSame(403, $noCsrfRes->getStatusCode());

        // 3. POST /admin/settings speichert alle Sektionen inkl. verschlüsselter Secrets (PRG 303)
        $smtpSecret = 'SmtpUltraSecretPass#9911';
        $imapSecret = 'ImapUltraSecretPass#8822';
        $watchdogSecretUrl = 'https://hc-ping.example.test/secret-watchdog-uuid-9999';

        $basePayload = [
            'app_name' => 'Kainz Status Monitor',
            'app_timezone' => 'Europe/Vienna',
            'session_idle_timeout_minutes' => '45',
            'session_absolute_timeout_hours' => '10',
            'session_max_concurrent' => '4',
            'security_hibp_enabled' => '1',
            'security_ping_rate_limit' => '60',
            'security_max_ping_body_bytes' => '16384',
            'endpoint_healthchecks' => '1',
            'endpoint_uptime_kuma' => '0',
            'endpoint_custom_api' => '1',
            'endpoint_webhook' => '1',
            'endpoint_email_imap' => '1',
            'smtp_host' => 'smtp.world4you.test',
            'smtp_port' => '587',
            'smtp_encryption' => 'tls',
            'smtp_username' => 'alerts@example.test',
            'smtp_password' => $smtpSecret,
            'smtp_from_email' => 'alerts@example.test',
            'smtp_from_name' => 'Status Monitor',
            'imap_host' => 'imap.world4you.test',
            'imap_port' => '993',
            'imap_encryption' => 'ssl',
            'imap_username' => 'hb@example.test',
            'imap_password' => $imapSecret,
            'imap_folder' => 'INBOX',
            'imap_poll_interval_minutes' => '3',
            'watchdog_enabled' => '1',
            'watchdog_url' => $watchdogSecretUrl,
            'watchdog_interval_minutes' => '10',
            'digest_enabled' => '1',
            'digest_send_time' => '07:30',
            'digest_timezone' => 'Europe/Vienna',
            'retention_pings_days' => '60',
            'retention_metrics_days' => '120',
            'retention_notification_logs_days' => '45',
            'retention_audit_logs_days' => '180',
        ];

        $saveRes = $this->sendHtml($app, 'POST', '/admin/settings', $adminSession->rawSessionToken, $adminSession->session->getCsrfToken(), $basePayload);
        self::assertSame(303, $saveRes->getStatusCode());
        self::assertSame('/admin/settings?notice=saved', $saveRes->getHeaderLine('Location'));

        // 4. Datenbank-Verifikation: Secrets liegen verschlüsselt (`is_encrypted=1`, `v1:...`) vor
        $em->clear();
        $settings->clearCache();

        foreach ([
            SettingsService::KEY_SMTP_PASSWORD => $smtpSecret,
            SettingsService::KEY_IMAP_PASSWORD => $imapSecret,
            SettingsService::KEY_WATCHDOG_URL => $watchdogSecretUrl,
        ] as $key => $plaintext) {
            $row = $em->find(AppSetting::class, $key);
            self::assertInstanceOf(AppSetting::class, $row);
            self::assertTrue($row->isEncrypted(), sprintf('Setting "%s" muss verschlüsselt sein.', $key));
            $rawCipher = $row->getSettingValue();
            self::assertIsString($rawCipher);
            self::assertStringStartsWith('v1:', $rawCipher);
            self::assertStringNotContainsString($plaintext, $rawCipher);
            self::assertSame($plaintext, $settings->get($key));
        }

        // 5. HTML-Maskierungs-Verifikation: Klartext-Secrets erscheinen NIEMALS im gerenderten Formular!
        $afterSaveGet = $this->sendHtml($app, 'GET', '/admin/settings?notice=saved', $adminSession->rawSessionToken, $adminSession->session->getCsrfToken());
        self::assertSame(200, $afterSaveGet->getStatusCode());
        $afterSaveHtml = (string) $afterSaveGet->getBody();
        self::assertStringContainsString('Kainz Status Monitor', $afterSaveHtml);
        self::assertStringContainsString('Gespeichert', $afterSaveHtml);
        self::assertStringContainsString('hc-ping.example.test', $afterSaveHtml);
        self::assertStringNotContainsString($smtpSecret, $afterSaveHtml);
        self::assertStringNotContainsString($imapSecret, $afterSaveHtml);
        self::assertStringNotContainsString('secret-watchdog-uuid-9999', $afterSaveHtml);

        // 6. Erneutes Speichern mit leeren Passwort-/Watchdog-Feldern behält verschlüsselte Secrets bei
        $keepSecretsPayload = $basePayload;
        $keepSecretsPayload['app_name'] = 'Kainz Status Monitor v2';
        $keepSecretsPayload['smtp_password'] = '';
        $keepSecretsPayload['imap_password'] = '';
        $keepSecretsPayload['watchdog_url'] = '';

        $resaveRes = $this->sendHtml($app, 'POST', '/admin/settings', $adminSession->rawSessionToken, $adminSession->session->getCsrfToken(), $keepSecretsPayload);
        self::assertSame(303, $resaveRes->getStatusCode());

        $settings->clearCache();
        self::assertSame('Kainz Status Monitor v2', $settings->get(SettingsService::KEY_APP_NAME));
        self::assertSame($smtpSecret, $settings->get(SettingsService::KEY_SMTP_PASSWORD));
        self::assertSame($imapSecret, $settings->get(SettingsService::KEY_IMAP_PASSWORD));
        self::assertSame($watchdogSecretUrl, $settings->get(SettingsService::KEY_WATCHDOG_URL));

        // 7. Cron-Token-Rotation: frische Re-Auth klappt & zeigt neuen 64-Hex-Token einmalig an (ASVS V7.5.1)
        $rotateOk = $this->sendHtml($app, 'POST', '/admin/settings/rotate-cron-token', $adminSession->rawSessionToken, $adminSession->session->getCsrfToken());
        self::assertSame(200, $rotateOk->getStatusCode());
        $rotateHtml = (string) $rotateOk->getBody();
        self::assertMatchesRegularExpression('/id="rotated-cron-token-value"[^>]*>[0-9a-f]{64}</', $rotateHtml);
        $settings->clearCache();
        $storedHash = $settings->get(SettingsService::KEY_CRON_TOKEN_HASH);
        self::assertIsString($storedHash);
        self::assertSame(64, strlen($storedHash));

        // Bei abgelaufener Re-Auth (> 10 Min) wird Cron-Token-Rotation mit 403 + X-Reauth-Required blockiert
        $connection->executeStatement(
            'UPDATE user_sessions SET reauthenticated_at = :ts WHERE id = :id',
            ['ts' => $now->modify('-15 minutes')->format('Y-m-d H:i:s'), 'id' => $adminSession->session->getId()],
        );
        $em->clear();

        $rotateBlocked = $this->sendHtml($app, 'POST', '/admin/settings/rotate-cron-token', $adminSession->rawSessionToken, $adminSession->session->getCsrfToken());
        self::assertSame(403, $rotateBlocked->getStatusCode());
        self::assertSame('1', $rotateBlocked->getHeaderLine('X-Reauth-Required'));
    }

    public function testAdminSystemUpdatesUsersAndReadOnlyAuditLogHtmlFlowsAndViewerForbidden(): void
    {
        $config = TestDatabaseFactory::createTestConfig(singleHostMode: false, requireHttps: true);
        $app = ApplicationFactory::create($config);
        $container = $app->getContainer();

        /** @var EntityManagerInterface $em */
        $em = $container->get(EntityManagerInterface::class);
        MigrationRunnerFactory::migrate($em, $config->rootPath . '/migrations', 'latest');

        /** @var PasswordService $passwordService */
        $passwordService = $container->get(PasswordService::class);
        /** @var SessionService $sessionService */
        $sessionService = $container->get(SessionService::class);

        $now = new DateTimeImmutable('now', new DateTimeZone('UTC'));
        $locA = new Location('Wien Zentrale', bin2hex(random_bytes(16)), $now);
        $locB = new Location('Graz Filiale', bin2hex(random_bytes(16)), $now);
        $em->persist($locA);
        $em->persist($locB);

        $admin = new User('admin_ui', 'admin-ui@example.test', $passwordService->hash('AdminUiSecret#2026'), UserRole::Admin, $now);
        $admin->setMustSetupMfa(false, $now);
        $viewer = new User('viewer_ui', 'viewer-ui@example.test', $passwordService->hash('ViewerUiSecret#2026'), UserRole::Viewer, $now);
        $viewer->setMustSetupMfa(false, $now);
        $viewer->assignLocation($locA);
        $em->persist($admin);
        $em->persist($viewer);

        $cveUpdate = new ComponentUpdate(
            componentType: ComponentType::Composer,
            componentName: 'twig/twig',
            installedVersion: '3.31.1',
            latestVersion: '3.32.0',
            updateType: ComponentUpdateType::Security,
            severity: ComponentUpdateSeverity::High,
            advisoryId: 'CVE-2026-99999',
            advisoryTitle: 'Test Security Advisory <script>alert(1)</script>',
            now: $now,
        );
        $em->persist($cveUpdate);
        $em->flush();

        $updateId = $cveUpdate->getId();
        $locAId = $locA->getId();
        self::assertNotNull($updateId);
        self::assertNotNull($locAId);

        $adminSession = $sessionService->createSession($admin, '127.0.0.1', 'Admin Browser', true, $now);
        $viewerSession = $sessionService->createSession($viewer, '198.51.100.10', 'Viewer Browser', true, $now);

        // 1. Viewer erhält 403 auf alle Admin-Seiten (ASVS V8.2.1 / V13.4.5)
        foreach (['/admin/settings', '/admin/system-updates', '/admin/users', '/admin/audit-log'] as $adminPath) {
            $res = $this->sendHtml($app, 'GET', $adminPath, $viewerSession->rawSessionToken, $viewerSession->session->getCsrfToken());
            self::assertSame(403, $res->getStatusCode(), sprintf('Viewer muss 403 auf %s erhalten.', $adminPath));
        }

        // 2. Admin: System & Updates HTML-Ansicht + XSS-Escaping + Quittieren + Einstellungen
        $updGet = $this->sendHtml($app, 'GET', '/admin/system-updates', $adminSession->rawSessionToken, $adminSession->session->getCsrfToken());
        self::assertSame(200, $updGet->getStatusCode());
        $updHtml = (string) $updGet->getBody();
        self::assertStringContainsString('twig/twig', $updHtml);
        self::assertStringContainsString('CVE-2026-99999', $updHtml);
        self::assertStringContainsString('&lt;script&gt;alert(1)&lt;/script&gt;', $updHtml);
        self::assertStringNotContainsString('<script>alert(1)</script>', $updHtml);

        $ackRes = $this->sendHtml(
            $app,
            'POST',
            '/admin/system-updates/' . $updateId . '/acknowledge',
            $adminSession->rawSessionToken,
            $adminSession->session->getCsrfToken(),
            ['action' => 'acknowledge'],
        );
        self::assertSame(303, $ackRes->getStatusCode());
        self::assertSame('/admin/system-updates?notice=acknowledged', $ackRes->getHeaderLine('Location'));

        $updSettingsRes = $this->sendHtml(
            $app,
            'POST',
            '/admin/system-updates/settings',
            $adminSession->rawSessionToken,
            $adminSession->session->getCsrfToken(),
            ['enabled' => '1', 'notify_minor' => '0', 'notify_major' => '1', 'cve_reminder_days' => '10'],
        );
        self::assertSame(303, $updSettingsRes->getStatusCode());
        self::assertSame('/admin/system-updates?notice=settings_saved', $updSettingsRes->getHeaderLine('Location'));

        // 3. Admin: Benutzerverwaltung HTML-Ansicht & neuen Benutzer via Formular anlegen
        $usersGet = $this->sendHtml($app, 'GET', '/admin/users', $adminSession->rawSessionToken, $adminSession->session->getCsrfToken());
        self::assertSame(200, $usersGet->getStatusCode());
        $usersHtml = (string) $usersGet->getBody();
        self::assertStringContainsString('Benutzerverwaltung', $usersHtml);
        self::assertStringContainsString('viewer_ui', $usersHtml);
        self::assertStringContainsString('Alle Sitzungen aller Benutzer beenden', $usersHtml);

        $createUserRes = $this->sendHtml(
            $app,
            'POST',
            '/admin/users',
            $adminSession->rawSessionToken,
            $adminSession->session->getCsrfToken(),
            [
                'username' => 'viewer_new',
                'email' => 'viewer-new@example.test',
                'password' => 'SuperSafeViewerPass#2026',
                'role' => 'viewer',
                'location_ids' => [(string) $locAId],
            ],
        );
        self::assertSame(303, $createUserRes->getStatusCode());
        self::assertSame('/admin/users?notice=created', $createUserRes->getHeaderLine('Location'));

        // 4. Admin: Schreibgeschütztes Sicherheits-Audit-Log (/admin/audit-log) zeigt erzeugte Events ohne Lösch-/Editier-Aktionen
        $auditGet = $this->sendHtml($app, 'GET', '/admin/audit-log?event=admin', $adminSession->rawSessionToken, $adminSession->session->getCsrfToken());
        self::assertSame(200, $auditGet->getStatusCode());
        $auditHtml = (string) $auditGet->getBody();
        self::assertStringContainsString('Sicherheits-Audit-Log', $auditHtml);
        self::assertStringContainsString('Schreibgeschützt', $auditHtml);
        self::assertStringContainsString('admin.user.created', $auditHtml);
        self::assertStringNotContainsString('/admin/audit-log/delete', $auditHtml);
    }

    public function testViewerAccountChannelsQuietHoursSecretMaskingSessionsAndIdorProtection(): void
    {
        $config = TestDatabaseFactory::createTestConfig(singleHostMode: false, requireHttps: true);
        $app = ApplicationFactory::create($config);
        $container = $app->getContainer();

        /** @var EntityManagerInterface $em */
        $em = $container->get(EntityManagerInterface::class);
        MigrationRunnerFactory::migrate($em, $config->rootPath . '/migrations', 'latest');

        /** @var PasswordService $passwordService */
        $passwordService = $container->get(PasswordService::class);
        /** @var SessionService $sessionService */
        $sessionService = $container->get(SessionService::class);
        /** @var NotificationChannelService $channelService */
        $channelService = $container->get(NotificationChannelService::class);

        $now = new DateTimeImmutable('now', new DateTimeZone('UTC'));
        $locAssigned = new Location('Zuhause Wien', bin2hex(random_bytes(16)), $now);
        $locForeign = new Location('Geheimer Standort', bin2hex(random_bytes(16)), $now);
        $em->persist($locAssigned);
        $em->persist($locForeign);

        $admin = new User('admin_acc', 'admin-acc@example.test', $passwordService->hash('AdminAccSecret#2026'), UserRole::Admin, $now);
        $admin->setMustSetupMfa(false, $now);
        $viewer = new User('viewer_acc', 'viewer-acc@example.test', $passwordService->hash('ViewerAccSecret#2026'), UserRole::Viewer, $now);
        $viewer->setMustSetupMfa(false, $now);
        $viewer->assignLocation($locAssigned);
        $em->persist($admin);
        $em->persist($viewer);
        $em->flush();

        $locAssignedId = $locAssigned->getId();
        $locForeignId = $locForeign->getId();
        self::assertNotNull($locAssignedId);
        self::assertNotNull($locForeignId);

        // Admin besitzt eigenen Alarmierungskanal (Ziel für IDOR-Test)
        $adminChannel = $channelService->create(
            $admin,
            new NotificationChannelInput(
                type: NotificationChannelType::Email,
                label: 'Admin Private Mail',
                config: ['to' => 'admin-acc@example.test'],
            ),
            '127.0.0.1',
            $now,
        );
        $adminChannelId = $adminChannel->getId();
        self::assertNotNull($adminChannelId);

        $adminSession = $sessionService->createSession($admin, '127.0.0.1', 'Admin Device', true, $now);
        $viewerSession1 = $sessionService->createSession($viewer, '198.51.100.50', 'Viewer Laptop', true, $now);
        $viewerSession2 = $sessionService->createSession($viewer, '198.51.100.51', 'Viewer Smartphone', true, $now);

        // 1. Viewer öffnet /account -> sieht nur eigenen Standort & eigene Sessions, niemals Admin-Links oder fremden Standort
        $accRes = $this->sendHtml($app, 'GET', '/account', $viewerSession1->rawSessionToken, $viewerSession1->session->getCsrfToken());
        self::assertSame(200, $accRes->getStatusCode());
        $accHtml = (string) $accRes->getBody();
        self::assertStringContainsString('Zuhause Wien', $accHtml);
        self::assertStringNotContainsString('Geheimer Standort', $accHtml);
        self::assertStringNotContainsString('/admin/settings', $accHtml);
        self::assertStringNotContainsString('/admin/system-updates', $accHtml);
        self::assertStringContainsString('Viewer Laptop', $accHtml);
        self::assertStringContainsString('Viewer Smartphone', $accHtml);
        self::assertStringContainsString('/assets/js/account.js', $accHtml);
        // Twig 3.32.0 Regression (Null-Coalescing `??` auf Entity-Methoden & leeren Array-Keys unter strict_variables)
        self::assertStringContainsString('value="22:00"', $accHtml);
        self::assertStringContainsString('value="07:00"', $accHtml);
        self::assertStringContainsString('value="viewer-acc@example.test"', $accHtml);

        // 2. Viewer konfiguriert Ruhezeiten (Quiet Hours) & Tagesbericht via HTML-PRG
        $prefsRes = $this->sendHtml(
            $app,
            'POST',
            '/account/notifications',
            $viewerSession1->rawSessionToken,
            $viewerSession1->session->getCsrfToken(),
            [
                'quiet_hours_enabled' => '1',
                'quiet_hours_start' => '22:30',
                'quiet_hours_end' => '06:45',
                'timezone' => 'Europe/Vienna',
                'daily_digest_enabled' => '1',
            ],
        );
        self::assertSame(303, $prefsRes->getStatusCode());
        self::assertSame('/account?notice=preferences_updated#preferences', $prefsRes->getHeaderLine('Location'));

        // 3. Viewer legt eigenen Pushover-Kanal an -> Secrets werden verschlüsselt gespeichert & in HTML strikt maskiert!
        $poApiToken = 'aBcDeFgHiJkLmNoPqRsTuVwXyZ1234';
        $poUserKey = 'uSeRkEy1234567890AbCdEfGhIjKl';

        $createChRes = $this->sendHtml(
            $app,
            'POST',
            '/account/channels',
            $viewerSession1->rawSessionToken,
            $viewerSession1->session->getCsrfToken(),
            [
                'type' => 'pushover',
                'label' => 'Mein Handy Pushover',
                'is_enabled' => '1',
                'notify_on_down' => '1',
                'notify_on_warning' => '1',
                'notify_on_up' => '1',
                'repeat_interval_minutes' => '30',
                'scope_mode' => 'locations',
                'scope_location_ids' => [(string) $locAssignedId],
                'cfg_api_token' => $poApiToken,
                'cfg_user_key' => $poUserKey,
                'cfg_device' => 'iphone15',
            ],
        );
        self::assertSame(303, $createChRes->getStatusCode());
        self::assertSame('/account?notice=channel_created#channels', $createChRes->getHeaderLine('Location'));

        $em->clear();
        /** @var list<NotificationChannel> $viewerChannels */
        $viewerChannels = $em->getRepository(NotificationChannel::class)->findBy(['label' => 'Mein Handy Pushover']);
        self::assertCount(1, $viewerChannels);
        $viewerChannel = $viewerChannels[0];
        $viewerChannelId = $viewerChannel->getId();
        self::assertNotNull($viewerChannelId);
        self::assertStringStartsWith('v1:', $viewerChannel->getConfigEnc());
        self::assertStringNotContainsString($poApiToken, $viewerChannel->getConfigEnc());

        // Gerendertes HTML darf weder API-Token noch User-Key im Klartext enthalten!
        $accAfterCh = $this->sendHtml($app, 'GET', '/account', $viewerSession1->rawSessionToken, $viewerSession1->session->getCsrfToken());
        $accAfterChHtml = (string) $accAfterCh->getBody();
        self::assertStringContainsString('Mein Handy Pushover', $accAfterChHtml);
        self::assertStringNotContainsString($poApiToken, $accAfterChHtml);
        self::assertStringNotContainsString($poUserKey, $accAfterChHtml);

        // 4. Bearbeiten mit leeren Secret-Feldern behält verschlüsselte Pushover-Tokens bei
        $updateChRes = $this->sendHtml(
            $app,
            'POST',
            '/account/channels/' . $viewerChannelId,
            $viewerSession1->rawSessionToken,
            $viewerSession1->session->getCsrfToken(),
            [
                'type' => 'pushover',
                'label' => 'Mein Handy Pushover (Neu)',
                'is_enabled' => '1',
                'notify_on_down' => '1',
                'notify_on_warning' => '0',
                'notify_on_up' => '1',
                'repeat_interval_minutes' => '60',
                'scope_mode' => 'all',
                'cfg_api_token' => '',
                'cfg_user_key' => '',
                'cfg_device' => 'iphone16',
            ],
        );
        self::assertSame(303, $updateChRes->getStatusCode());

        $em->clear();
        $reloadedCh = $em->find(NotificationChannel::class, $viewerChannelId);
        self::assertInstanceOf(NotificationChannel::class, $reloadedCh);
        $decrypted = $channelService->decryptConfig($reloadedCh);
        self::assertSame($poApiToken, $decrypted['api_token']);
        self::assertSame($poUserKey, $decrypted['user_key']);
        self::assertSame('iphone16', $decrypted['device']);

        // 5. Viewer darf keinen Kanal an einen fremden Standort binden -> 422
        $foreignScopeRes = $this->sendHtml(
            $app,
            'POST',
            '/account/channels',
            $viewerSession1->rawSessionToken,
            $viewerSession1->session->getCsrfToken(),
            [
                'type' => 'email',
                'label' => 'Fremder Scope Versuch',
                'is_enabled' => '1',
                'notify_on_down' => '1',
                'scope_mode' => 'locations',
                'scope_location_ids' => [(string) $locForeignId],
                'cfg_to' => 'viewer-acc@example.test',
            ],
        );
        self::assertSame(422, $foreignScopeRes->getStatusCode());

        // 6. IDOR-Schutz: Viewer darf Admins Kanal weder testen noch bearbeiten noch löschen -> 403
        foreach ([
            '/account/channels/' . $adminChannelId . '/test',
            '/account/channels/' . $adminChannelId . '/delete',
            '/account/channels/' . $adminChannelId,
        ] as $idorPath) {
            $idorRes = $this->sendHtml(
                $app,
                'POST',
                $idorPath,
                $viewerSession1->rawSessionToken,
                $viewerSession1->session->getCsrfToken(),
                ['type' => 'email', 'label' => 'Hijack', 'cfg_to' => 'viewer-acc@example.test'],
            );
            self::assertSame(403, $idorRes->getStatusCode(), sprintf('IDOR-Zugriff auf %s muss 403 liefern.', $idorPath));
        }

        // 7. Eigene zweite Sitzung widerrufen (ASVS V7.5.2) klappt; fremde Admin-Sitzung widerrufen -> 403
        $revokeForeignSess = $this->sendHtml(
            $app,
            'POST',
            '/account/sessions/' . $adminSession->session->getId() . '/revoke',
            $viewerSession1->rawSessionToken,
            $viewerSession1->session->getCsrfToken(),
        );
        self::assertSame(403, $revokeForeignSess->getStatusCode());

        $revokeOwnSess = $this->sendHtml(
            $app,
            'POST',
            '/account/sessions/' . $viewerSession2->session->getId() . '/revoke',
            $viewerSession1->rawSessionToken,
            $viewerSession1->session->getCsrfToken(),
        );
        self::assertSame(303, $revokeOwnSess->getStatusCode());
        self::assertNull($sessionService->validateSession($viewerSession2->rawSessionToken));
        self::assertNotNull($sessionService->validateSession($viewerSession1->rawSessionToken));
    }

    /**
     * @param App<ContainerInterface> $app
     * @param array<string, mixed> $postBody
     */
    private function sendHtml(
        App $app,
        string $method,
        string $path,
        string $sessionToken,
        string $csrfToken,
        array $postBody = [],
        bool $includeCsrf = true,
    ): ResponseInterface {
        $factory = new ServerRequestFactory();
        $request = $factory->createServerRequest(
            $method,
            'https://ops.example.test' . $path,
            ['HTTPS' => 'on', 'REMOTE_ADDR' => '127.0.0.1'],
        )
            ->withHeader('Host', 'ops.example.test')
            ->withHeader('Accept', 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8')
            ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $sessionToken]);

        if ($method !== 'GET') {
            if ($includeCsrf) {
                $postBody['_csrf'] = $csrfToken;
            }
            $request = $request
                ->withHeader('Origin', 'https://ops.example.test')
                ->withHeader('Sec-Fetch-Site', 'same-origin')
                ->withParsedBody($postBody);
        }

        return $app->handle($request);
    }
}
