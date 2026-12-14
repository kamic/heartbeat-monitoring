<?php

declare(strict_types=1);

namespace App\Tests\Integration\View;

use App\Application\Service\Device\DeviceInput;
use App\Application\Service\Device\DeviceService;
use App\Application\Service\Help\HelpDocumentationService;
use App\Application\Service\Location\LocationService;
use App\Application\Service\SessionService;
use App\Application\Service\SettingsService;
use App\Bootstrap\ApplicationFactory;
use App\Config\BootstrapConfig;
use App\Domain\Entity\User;
use App\Domain\Enum\ScheduleType;
use App\Domain\Enum\UserRole;
use App\Http\CookieHelper;
use App\Infrastructure\Crypto\PasswordService;
use App\Infrastructure\Persistence\MigrationRunnerFactory;
use App\Tests\Support\TestDatabaseFactory;
use DateTimeImmutable;
use DateTimeZone;
use Doctrine\ORM\EntityManagerInterface;
use PHPUnit\Framework\TestCase;
use Psr\Container\ContainerInterface;
use Psr\Http\Message\ResponseInterface;
use Slim\App;
use Slim\Psr7\Factory\ServerRequestFactory;

/**
 * Deterministische HTTP-Integrationstests für T6.6: Integrierte Hilfeseiten (`/help` & `/help/{section}`).
 *
 * Verifiziert OWASP ASVS 5.0.0:
 * - V1.2.1: Kontextgerechte Ausgabekodierung aller dynamischen URL-Beispiele, App-Namen & IMAP-Adressmuster
 * - V13.4.5: Interne API-/Monitoring-Dokumentation ist niemals öffentlich erreichbar (Login-Pflicht,
 *   Blockierung auf Ping-Subdomain, keine Secret-Leaks, keine internen Admin-Konfigs für Viewer)
 */
final class HelpPagesTest extends TestCase
{
    /** @var list<string> */
    private const array ALL_SECTIONS = [
        HelpDocumentationService::SECTION_CRON,
        HelpDocumentationService::SECTION_MIGRATION,
        HelpDocumentationService::SECTION_CUSTOM_API,
        HelpDocumentationService::SECTION_EMAIL,
        HelpDocumentationService::SECTION_SECURITY,
    ];

    public function testHelpPagesRequireAuthenticationMfaCompletionAndUiSubdomain(): void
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

        // 1. Unauthentifizierte HTML-Aufrufe auf /help und alle 5 Themen -> 302 /login (ASVS V13.4.5)
        $paths = ['/help'];
        foreach (self::ALL_SECTIONS as $section) {
            $paths[] = '/help/' . $section;
        }

        foreach ($paths as $path) {
            $htmlRes = $this->sendRequest($app, 'GET', $path, host: 'ops.example.test');
            self::assertSame(302, $htmlRes->getStatusCode(), sprintf('Unauthentifiziertes GET %s muss weiterleiten.', $path));
            self::assertSame('/login', $htmlRes->getHeaderLine('Location'));
            self::assertStringNotContainsString('cron-job.org', (string) $htmlRes->getBody());

            $jsonRes = $this->sendRequest($app, 'GET', $path, host: 'ops.example.test', accept: 'application/json');
            self::assertSame(401, $jsonRes->getStatusCode(), sprintf('Unauthentifiziertes JSON GET %s muss 401 liefern.', $path));

            // Auf der Ping-/Cron-Subdomain strikt 404 (HostIsolationMiddleware)
            $pingHostRes = $this->sendRequest($app, 'GET', $path, host: 'hb.example.test');
            self::assertSame(404, $pingHostRes->getStatusCode(), sprintf('GET %s auf Ping-Subdomain muss 404 liefern.', $path));
        }

        // 2. Benutzer mit ausstehendem MFA-Onboarding darf /help nicht vorab einsehen
        /** @var PasswordService $passwordService */
        $passwordService = $container->get(PasswordService::class);
        /** @var SessionService $sessionService */
        $sessionService = $container->get(SessionService::class);

        $now = new DateTimeImmutable('now', new DateTimeZone('UTC'));
        $pendingMfaUser = new User('mfa_pending', 'pending@example.test', $passwordService->hash('PendingMfaPass#2026'), UserRole::Viewer, $now);
        $pendingMfaUser->setMustSetupMfa(true, $now);
        $em->persist($pendingMfaUser);
        $em->flush();

        $pendingSession = $sessionService->createSession($pendingMfaUser, '127.0.0.1', 'Browser', true, $now);
        $pendingRes = $this->sendRequest($app, 'GET', '/help', host: 'ops.example.test', sessionToken: $pendingSession->rawSessionToken);
        self::assertSame(302, $pendingRes->getStatusCode());
        self::assertSame('/mfa/setup', $pendingRes->getHeaderLine('Location'));
    }

    public function testAllHelpPagesRenderCompleteContentForAdminAndViewerWithoutSecretLeak(): void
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
        $settings->set(SettingsService::KEY_APP_NAME, 'Heimnetz Monitor');
        $settings->set(SettingsService::KEY_IMAP_USERNAME, 'heartbeat-inbox@world4you.test');
        $settings->set(SettingsService::KEY_IMAP_PASSWORD, 'UltraSecretImapPassword#9911');
        $settings->set(SettingsService::KEY_SMTP_PASSWORD, 'UltraSecretSmtpPassword#8822');
        $settings->set(SettingsService::KEY_WATCHDOG_URL, 'https://hc-ping.example.test/super-secret-wd-uuid');

        /** @var PasswordService $passwordService */
        $passwordService = $container->get(PasswordService::class);
        /** @var SessionService $sessionService */
        $sessionService = $container->get(SessionService::class);
        /** @var LocationService $locationService */
        $locationService = $container->get(LocationService::class);
        /** @var DeviceService $deviceService */
        $deviceService = $container->get(DeviceService::class);

        $now = new DateTimeImmutable('now', new DateTimeZone('UTC'));
        $admin = new User('help_admin', 'help-admin@example.test', $passwordService->hash('HelpAdminPass#2026'), UserRole::Admin, $now);
        $admin->setMustSetupMfa(false, $now);
        $viewer = new User('help_viewer', 'help-viewer@example.test', $passwordService->hash('HelpViewerPass#2026'), UserRole::Viewer, $now);
        $viewer->setMustSetupMfa(false, $now);
        $em->persist($admin);
        $em->persist($viewer);
        $em->flush();

        $location = $locationService->create($admin, 'Zuhause', '127.0.0.1');
        $device = $deviceService->create($admin, new DeviceInput(
            locationId: $location->getId() ?? 0,
            name: 'Synology NAS',
            placement: 'Keller',
            slug: 'synology-nas',
            description: 'Testgerät',
            scheduleType: ScheduleType::Simple,
            intervalSeconds: 3600,
            cronExpression: null,
            cronTimezone: 'Europe/Vienna',
            graceSeconds: 300,
        ), '127.0.0.1');

        $forbiddenSecrets = [
            'UltraSecretImapPassword#9911',
            'UltraSecretSmtpPassword#8822',
            'super-secret-wd-uuid',
            $location->getPingKey(),
            $device->getPingUuid(),
            $device->getPingToken(),
        ];

        $adminSession = $sessionService->createSession($admin, '127.0.0.1', 'Admin Browser', true, $now);
        $viewerSession = $sessionService->createSession($viewer, '127.0.0.1', 'Viewer Browser', true, $now);

        // 1. Admin: Übersicht /help
        $adminOverviewRes = $this->sendRequest($app, 'GET', '/help', host: 'ops.example.test', sessionToken: $adminSession->rawSessionToken);
        self::assertSame(200, $adminOverviewRes->getStatusCode());
        $adminOverviewHtml = (string) $adminOverviewRes->getBody();
        self::assertStringContainsString('Hilfe &amp; Integrations-Dokumentation', $adminOverviewHtml);
        self::assertStringContainsString('https://hb.example.test', $adminOverviewHtml);
        self::assertStringContainsString('href="/admin/settings"', $adminOverviewHtml);
        self::assertStringContainsString('Aktivierte Heartbeat-Endpunkte', $adminOverviewHtml);
        foreach (self::ALL_SECTIONS as $section) {
            self::assertStringContainsString('/help/' . $section, $adminOverviewHtml);
        }
        $this->assertNoSecrets($adminOverviewHtml, $forbiddenSecrets);

        // 2. Admin: Thema 1 – cron-job.org
        $cronHtml = $this->assertSectionOk($app, HelpDocumentationService::SECTION_CRON, $adminSession->rawSessionToken, $forbiddenSecrets);
        self::assertStringContainsString('https://hb.example.test/cron/run', $cronHtml);
        self::assertStringContainsString('Authorization: Bearer', $cronHtml);
        self::assertStringContainsString('cron_locks', $cronHtml);
        self::assertStringContainsString('426 Upgrade Required', $cronHtml);
        self::assertStringContainsString('Nach 3 Fehlschlägen in Folge', $cronHtml);

        // 3. Admin: Thema 2 – Migration von healthchecks.io & Uptime Kuma
        $migrationHtml = $this->assertSectionOk($app, HelpDocumentationService::SECTION_MIGRATION, $adminSession->rawSessionToken, $forbiddenSecrets);
        self::assertStringContainsString('https://hb.example.test/ping/&lt;DEVICE_UUID&gt;', $migrationHtml);
        self::assertStringContainsString('https://hb.example.test/ping/&lt;LOCATION_PING_KEY&gt;/&lt;DEVICE_SLUG&gt;', $migrationHtml);
        self::assertStringContainsString('https://hb.example.test/api/push/&lt;DEVICE_PING_TOKEN&gt;?status=up&amp;msg=OK&amp;ping=42', $migrationHtml);
        self::assertStringContainsString('ping_ms', $migrationHtml);
        self::assertStringContainsString('https://hb.example.test/webhook/&lt;DEVICE_PING_TOKEN&gt;', $migrationHtml);

        // 4. Admin: Thema 3 – Eigener JSON-Metrik-Endpunkt + alle 4 Beispiel-Skripte
        $apiHtml = $this->assertSectionOk($app, HelpDocumentationService::SECTION_CUSTOM_API, $adminSession->rawSessionToken, $forbiddenSecrets);
        self::assertStringContainsString('https://hb.example.test/api/v1/heartbeat', $apiHtml);
        self::assertStringContainsString('duration_ms', $apiHtml);
        self::assertStringContainsString('exit_code', $apiHtml);
        self::assertStringContainsString('run_id', $apiHtml);
        // Alle geforderten Beispiel-Skripte (Bash minimal + Linux-Metrik-Cron + Crontab-Jitter, PowerShell, Python, Home Assistant rest_command)
        self::assertStringContainsString('#!/usr/bin/env bash', $apiHtml);
        self::assertStringContainsString('help-script-linux-metrics', $apiHtml);
        self::assertStringContainsString('help-script-qnap-metrics', $apiHtml);
        self::assertStringContainsString('qnap-heartbeat-metrics.sh', $apiHtml);
        self::assertStringContainsString('qnap_fw_update_available', $apiHtml);
        self::assertStringContainsString('help-script-crontab-jitter', $apiHtml);
        self::assertStringContainsString('FixedRandomDelay=true', $apiHtml);
        self::assertStringContainsString('shuf -i 0-45 -n 1', $apiHtml);
        self::assertStringContainsString('disk_root_percent', $apiHtml);
        self::assertStringContainsString('--http1.1', $apiHtml);
        self::assertStringContainsString('send_heartbeat()', $apiHtml);
        self::assertStringContainsString('6|7|28|35|52|56', $apiHtml);
        self::assertStringContainsString('Invoke-RestMethod', $apiHtml);
        self::assertStringContainsString('urllib.request', $apiHtml);
        self::assertStringContainsString('rest_command:', $apiHtml);
        self::assertStringContainsString('heartbeat_push:', $apiHtml);

        // 5. Admin: Thema 4 – E-Mail-Heartbeats (Admin sieht konfiguriertes Plus-Adress-Muster, aber niemals Passwort)
        $emailHtml = $this->assertSectionOk($app, HelpDocumentationService::SECTION_EMAIL, $adminSession->rawSessionToken, $forbiddenSecrets);
        self::assertStringContainsString('heartbeat-inbox+hb+&lt;DEVICE_PING_TOKEN&gt;@world4you.test', $emailHtml);
        self::assertStringContainsString('[hb:&lt;DEVICE_PING_TOKEN&gt;]', $emailHtml);
        self::assertStringContainsString('ext-imap', $emailHtml);

        // 6. Admin: Thema 5 – Passkeys / 2FA & Notfall-Recovery
        $securityHtml = $this->assertSectionOk($app, HelpDocumentationService::SECTION_SECURITY, $adminSession->rawSessionToken, $forbiddenSecrets);
        self::assertStringContainsString('userVerification = required', $securityHtml);
        self::assertStringContainsString('RFC-6238', $securityHtml);
        self::assertStringContainsString('XXXXX-XXXXX', $securityHtml);
        self::assertStringContainsString('href="/admin/users"', $securityHtml);

        // 7. Unbekannte Hilfeseite -> sauberer 404 (HTML & JSON)
        $notFoundHtmlRes = $this->sendRequest($app, 'GET', '/help/gibt-es-nicht', host: 'ops.example.test', sessionToken: $adminSession->rawSessionToken);
        self::assertSame(404, $notFoundHtmlRes->getStatusCode());
        self::assertStringContainsString('Hilfeseite existiert nicht', (string) $notFoundHtmlRes->getBody());

        $notFoundJsonRes = $this->sendRequest($app, 'GET', '/help/gibt-es-nicht', host: 'ops.example.test', sessionToken: $adminSession->rawSessionToken, accept: 'application/json');
        self::assertSame(404, $notFoundJsonRes->getStatusCode());

        // 8. Viewer: Alle Hilfeseiten erreichbar (200), aber KEINE Admin-Links & KEINE interne IMAP-Postfachadresse (ASVS V13.4.5)
        $viewerOverviewRes = $this->sendRequest($app, 'GET', '/help', host: 'ops.example.test', sessionToken: $viewerSession->rawSessionToken);
        self::assertSame(200, $viewerOverviewRes->getStatusCode());
        $viewerOverviewHtml = (string) $viewerOverviewRes->getBody();
        self::assertStringNotContainsString('href="/admin/settings"', $viewerOverviewHtml);
        self::assertStringNotContainsString('Aktivierte Heartbeat-Endpunkte', $viewerOverviewHtml);
        $this->assertNoSecrets($viewerOverviewHtml, $forbiddenSecrets);

        foreach (self::ALL_SECTIONS as $section) {
            $viewerSectionHtml = $this->assertSectionOk($app, $section, $viewerSession->rawSessionToken, $forbiddenSecrets);
            self::assertStringNotContainsString('href="/admin/settings"', $viewerSectionHtml);
            self::assertStringNotContainsString('href="/admin/users"', $viewerSectionHtml);
            self::assertStringNotContainsString('heartbeat-inbox@world4you.test', $viewerSectionHtml);
            self::assertStringNotContainsString('heartbeat-inbox+hb+', $viewerSectionHtml);
        }

        // 9. JSON-Negotiation auf /help und /help/custom-api
        $adminJsonRes = $this->sendRequest($app, 'GET', '/help', host: 'ops.example.test', sessionToken: $adminSession->rawSessionToken, accept: 'application/json');
        self::assertSame(200, $adminJsonRes->getStatusCode());
        self::assertStringContainsString('application/json', $adminJsonRes->getHeaderLine('Content-Type'));
        /** @var array<string, mixed> $adminJson */
        $adminJson = json_decode((string) $adminJsonRes->getBody(), true, 16, JSON_THROW_ON_ERROR);
        self::assertArrayHasKey('endpoints', $adminJson);
        self::assertCount(5, (array) $adminJson['topics']);

        $viewerJsonRes = $this->sendRequest($app, 'GET', '/help', host: 'ops.example.test', sessionToken: $viewerSession->rawSessionToken, accept: 'application/json');
        self::assertSame(200, $viewerJsonRes->getStatusCode());
        /** @var array<string, mixed> $viewerJson */
        $viewerJson = json_decode((string) $viewerJsonRes->getBody(), true, 16, JSON_THROW_ON_ERROR);
        self::assertArrayNotHasKey('endpoints', $viewerJson);
    }

    public function testDynamicUrlExamplesAppNameAndImapPatternAreEscapedAgainstXss(): void
    {
        $xssHostPayload = 'hb.example.test"><script>alert(1)</script>';
        $xssAppName = 'Monitor <script>alert("app")</script>';
        $xssImapUser = 'box"><img src=x onerror=alert(2)>@example.test';

        $config = BootstrapConfig::fromArray([
            'environment' => 'test',
            'debug' => false,
            'app_master_key' => TestDatabaseFactory::TEST_MASTER_KEY,
            'hosts' => [
                'ui_host' => 'ops.example.test',
                'ping_host' => $xssHostPayload,
                'single_host_mode' => false,
                'require_https' => true,
            ],
            'database' => [
                'driver' => 'pdo_sqlite',
                'memory' => true,
            ],
            'paths' => [
                'root' => dirname(__DIR__, 3),
            ],
        ]);

        $app = ApplicationFactory::create($config);
        $container = $app->getContainer();

        /** @var EntityManagerInterface $em */
        $em = $container->get(EntityManagerInterface::class);
        MigrationRunnerFactory::migrate($em, $config->rootPath . '/migrations', 'latest');

        /** @var SettingsService $settings */
        $settings = $container->get(SettingsService::class);
        $settings->seedDefaults();
        $settings->set(SettingsService::KEY_APP_NAME, $xssAppName);
        $settings->set(SettingsService::KEY_IMAP_USERNAME, $xssImapUser);

        /** @var PasswordService $passwordService */
        $passwordService = $container->get(PasswordService::class);
        /** @var SessionService $sessionService */
        $sessionService = $container->get(SessionService::class);

        $now = new DateTimeImmutable('now', new DateTimeZone('UTC'));
        $admin = new User('xss_admin', 'xss-admin@example.test', $passwordService->hash('XssAdminPass#2026'), UserRole::Admin, $now);
        $admin->setMustSetupMfa(false, $now);
        $em->persist($admin);
        $em->flush();

        $session = $sessionService->createSession($admin, '127.0.0.1', 'Browser', true, $now);

        $paths = ['/help'];
        foreach (self::ALL_SECTIONS as $section) {
            $paths[] = '/help/' . $section;
        }

        foreach ($paths as $path) {
            $res = $this->sendRequest($app, 'GET', $path, host: 'ops.example.test', sessionToken: $session->rawSessionToken);
            self::assertSame(200, $res->getStatusCode(), sprintf('GET %s muss 200 liefern.', $path));
            $html = (string) $res->getBody();

            // ASVS V1.2.1: Niemals unescaped HTML/Script-Tags aus dynamischen Host-/App-/IMAP-Werten
            self::assertStringNotContainsString('<script>alert(1)</script>', $html);
            self::assertStringNotContainsString('<script>alert("app")</script>', $html);
            self::assertStringNotContainsString('<img src=x onerror=alert(2)>', $html);

            // Positiver Nachweis, dass dynamische Inhalte tatsächlich gerendert und korrekt HTML-kodiert wurden
            self::assertStringContainsString('&lt;script&gt;alert(&quot;app&quot;)&lt;/script&gt;', $html);
        }

        // Dynamische URLs auf /help/cron-job, /help/migration, /help/custom-api enthalten escaped pingHost
        foreach ([
            HelpDocumentationService::SECTION_CRON,
            HelpDocumentationService::SECTION_MIGRATION,
            HelpDocumentationService::SECTION_CUSTOM_API,
        ] as $urlSection) {
            $res = $this->sendRequest($app, 'GET', '/help/' . $urlSection, host: 'ops.example.test', sessionToken: $session->rawSessionToken);
            $html = (string) $res->getBody();
            self::assertStringContainsString('hb.example.test&quot;&gt;&lt;script&gt;alert(1)&lt;/script&gt;', $html);
        }

        // Dynamische IMAP-Plus-Adresse auf /help/email-heartbeats ist sauber escaped
        $emailRes = $this->sendRequest($app, 'GET', '/help/' . HelpDocumentationService::SECTION_EMAIL, host: 'ops.example.test', sessionToken: $session->rawSessionToken);
        $emailHtml = (string) $emailRes->getBody();
        self::assertStringContainsString('box&quot;&gt;&lt;img src=x onerror=alert(2)&gt;+hb+', $emailHtml);
    }

    /**
     * @param App<ContainerInterface> $app
     * @param list<string>            $forbiddenSecrets
     */
    private function assertSectionOk(App $app, string $section, string $sessionToken, array $forbiddenSecrets): string
    {
        $res = $this->sendRequest($app, 'GET', '/help/' . $section, host: 'ops.example.test', sessionToken: $sessionToken);
        self::assertSame(200, $res->getStatusCode(), sprintf('GET /help/%s muss 200 liefern.', $section));
        self::assertStringContainsString('text/html', $res->getHeaderLine('Content-Type'));
        $html = (string) $res->getBody();
        $this->assertNoSecrets($html, $forbiddenSecrets);

        return $html;
    }

    /**
     * @param list<string> $secrets
     */
    private function assertNoSecrets(string $html, array $secrets): void
    {
        foreach ($secrets as $secret) {
            self::assertStringNotContainsString($secret, $html, 'Hilfeseiten dürfen niemals echte Secrets oder Geräte-Tokens enthalten.');
        }
    }

    /**
     * @param App<ContainerInterface> $app
     */
    private function sendRequest(
        App $app,
        string $method,
        string $path,
        string $host,
        ?string $sessionToken = null,
        string $accept = 'text/html',
    ): ResponseInterface {
        $factory = new ServerRequestFactory();
        $request = $factory->createServerRequest($method, sprintf('https://%s%s', $host, $path), [
            'HTTPS' => 'on',
            'REMOTE_ADDR' => '127.0.0.1',
        ]);

        $request = $request
            ->withHeader('Host', $host)
            ->withHeader('Accept', $accept);

        if ($sessionToken !== null) {
            $request = $request->withCookieParams([
                CookieHelper::PROD_SESSION_COOKIE => $sessionToken,
            ]);
        }

        return $app->handle($request);
    }
}
