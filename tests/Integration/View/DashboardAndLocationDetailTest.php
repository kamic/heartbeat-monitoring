<?php

declare(strict_types=1);

namespace App\Tests\Integration\View;

use App\Application\Service\Cron\CronLockService;
use App\Application\Service\Device\DeviceInput;
use App\Application\Service\Device\DeviceService;
use App\Application\Service\Location\LocationService;
use App\Application\Service\SessionService;
use App\Bootstrap\ApplicationFactory;
use App\Domain\Entity\ComponentUpdate;
use App\Domain\Entity\User;
use App\Domain\Enum\ComponentType;
use App\Domain\Enum\ComponentUpdateSeverity;
use App\Domain\Enum\ComponentUpdateType;
use App\Domain\Enum\DeviceStatus;
use App\Domain\Enum\ScheduleType;
use App\Domain\Enum\UserRole;
use App\Http\CookieHelper;
use App\Http\Middleware\SecurityHeadersMiddleware;
use App\Infrastructure\Crypto\PasswordService;
use App\Infrastructure\Persistence\MigrationRunnerFactory;
use App\Tests\Support\TestDatabaseFactory;
use DateTimeImmutable;
use DateTimeZone;
use Doctrine\ORM\EntityManagerInterface;
use PHPUnit\Framework\TestCase;
use Slim\Psr7\Factory\ServerRequestFactory;

/**
 * HTTP-Integrationstests für Übersichts-Dashboard (`/`) & Standort-Detailseite (`/locations/{id}`, T6.2).
 *
 * Verifiziert OWASP ASVS 5.0.0:
 * - V1.2.1: XSS-Payloads in Gerätenamen/Metriken werden in HTML sauber escaped
 * - V8.2.2: IDOR-Schutz (Viewer sieht nur zugewiesene Standorte, fremder Standort = 403)
 * - V8.2.3: BOPLA-Schutz (`ping_key`, `ping_uuid`, `ping_token` strikt für Viewer ausgeblendet)
 * - V13.4.5: Admin-exklusives Update-Banner & Admin-Steuerungselemente für Viewer vollständig unsichtbar
 */
final class DashboardAndLocationDetailTest extends TestCase
{
    public function testDashboardAndLocationDetailForAdminVsViewerWithXssAndPauseFlow(): void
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
        /** @var LocationService $locationService */
        $locationService = $container->get(LocationService::class);
        /** @var DeviceService $deviceService */
        $deviceService = $container->get(DeviceService::class);
        /** @var CronLockService $cronLockService */
        $cronLockService = $container->get(CronLockService::class);

        $now = new DateTimeImmutable('now', new DateTimeZone('UTC'));

        // Benutzer anlegen: Admin & Viewer
        $admin = new User('admin_ui', 'admin.ui@example.test', $passwordService->hash('AdminUiSecurePass#2026'), UserRole::Admin, $now);
        $admin->setMustSetupMfa(false, $now);
        $viewer = new User('viewer_ui', 'viewer.ui@example.test', $passwordService->hash('ViewerUiSecurePass#2026'), UserRole::Viewer, $now);
        $viewer->setMustSetupMfa(false, $now);
        $em->persist($admin);
        $em->persist($viewer);
        $em->flush();

        // 2 Standorte anlegen; Viewer erhält NUR Zugriff auf Standort 1 ("Zuhause")
        $locHome = $locationService->create($admin, 'Zuhause', '127.0.0.1', $now);
        $locOffice = $locationService->create($admin, 'Büro Wien', '127.0.0.1', $now);
        $locHomeId = $locHome->getId();
        $locOfficeId = $locOffice->getId();
        self::assertNotNull($locHomeId);
        self::assertNotNull($locOfficeId);

        $viewer->assignLocation($locHome);
        $em->flush();

        // Geräte anlegen (inkl. XSS-Payload im Gerätenamen + Metrik-Vorschau)
        $xssDeviceName = 'Sensor <script>alert("xss")</script> Keller';
        $devHomeUp = $deviceService->create(
            $admin,
            new DeviceInput(
                locationId: $locHomeId,
                name: $xssDeviceName,
                placement: 'Keller Technikraum',
                slug: 'sensor-keller',
                description: 'Haupt-NAS',
                scheduleType: ScheduleType::Simple,
                intervalSeconds: 300,
                cronExpression: null,
                cronTimezone: 'Europe/Vienna',
                graceSeconds: 60,
                filterRules: null,
            ),
            '127.0.0.1',
            $now,
        );
        $devHomeUp->updateStatus(DeviceStatus::Up, $now);
        $devHomeUp->setLastPingAt($now->modify('-2 minutes'));
        $devHomeUp->setNextDueAt($now->modify('+4 minutes'));
        $devHomeUp->setLastMetricsJson(json_encode([
            'disk_percent' => ['value_numeric' => 78.5, 'value_text' => null, 'unit' => '%', 'recorded_at' => $now->format('Y-m-d\TH:i:s\Z')],
            'temp_c' => ['value_numeric' => 42, 'value_text' => null, 'unit' => '°C', 'recorded_at' => $now->format('Y-m-d\TH:i:s\Z')],
        ], JSON_THROW_ON_ERROR));

        $devHomeDown = $deviceService->create(
            $admin,
            new DeviceInput(
                locationId: $locHomeId,
                name: 'Backup Pi',
                placement: 'Wohnzimmer',
                slug: 'backup-pi',
                description: null,
                scheduleType: ScheduleType::Simple,
                intervalSeconds: 600,
                cronExpression: null,
                cronTimezone: 'Europe/Vienna',
                graceSeconds: 120,
                filterRules: null,
            ),
            '127.0.0.1',
            $now,
        );
        $devHomeDown->updateStatus(DeviceStatus::Down, $now);
        $devHomeDown->setLastPingAt($now->modify('-20 minutes'));
        $devHomeDown->setNextDueAt($now->modify('-5 minutes'));

        $devOfficeWarn = $deviceService->create(
            $admin,
            new DeviceInput(
                locationId: $locOfficeId,
                name: 'Büro Router',
                placement: 'Serverrack',
                slug: 'buero-router',
                description: null,
                scheduleType: ScheduleType::Simple,
                intervalSeconds: 300,
                cronExpression: null,
                cronTimezone: 'Europe/Vienna',
                graceSeconds: 60,
                filterRules: null,
            ),
            '127.0.0.1',
            $now,
        );
        $devOfficeWarn->updateStatus(DeviceStatus::Warning, $now);

        // Aktiven Cron-Lauf eintragen -> Cron-Status-Indikator "Cron aktiv"
        $cronLockService->release(CronLockService::LOCK_MAIN, $now->modify('-30 seconds'), 'ok', 142, ['evaluated' => 3]);

        // Offene Sicherheitsmeldung + reguläres Update eintragen (Admin-exklusives Banner)
        $cveUpdate = new ComponentUpdate(
            componentType: ComponentType::Composer,
            componentName: 'slim/slim',
            installedVersion: '4.16.0',
            latestVersion: '4.16.1',
            updateType: ComponentUpdateType::Security,
            severity: ComponentUpdateSeverity::High,
            advisoryId: 'PKSA-2026-0001',
            advisoryTitle: 'Test Advisory',
            advisoryUrl: 'https://packagist.org/packages/slim/slim',
            now: $now,
        );
        $minorUpdate = new ComponentUpdate(
            componentType: ComponentType::Composer,
            componentName: 'twig/twig',
            installedVersion: '3.30.0',
            latestVersion: '3.31.1',
            updateType: ComponentUpdateType::Minor,
            severity: ComponentUpdateSeverity::Info,
            now: $now,
        );
        $em->persist($cveUpdate);
        $em->persist($minorUpdate);
        $em->flush();

        $adminSession = $sessionService->createSession($admin, '127.0.0.1', 'PHPUnit-Admin', true, $now);
        $viewerSession = $sessionService->createSession($viewer, '198.51.100.55', 'PHPUnit-Viewer', true, $now);
        $factory = new ServerRequestFactory();

        // 1. Unauthentifiziert auf UI-Host -> Redirect /login; Ping-Host -> 404
        $anonRes = $app->handle(
            $factory->createServerRequest('GET', 'https://ops.example.test/', ['HTTPS' => 'on', 'REMOTE_ADDR' => '127.0.0.1'])
                ->withHeader('Host', 'ops.example.test')
                ->withHeader('Accept', 'text/html'),
        );
        self::assertSame(302, $anonRes->getStatusCode());
        self::assertSame('/login', $anonRes->getHeaderLine('Location'));

        $pingHostRes = $app->handle(
            $factory->createServerRequest('GET', 'https://hb.example.test/', ['HTTPS' => 'on', 'REMOTE_ADDR' => '127.0.0.1'])
                ->withHeader('Host', 'hb.example.test'),
        );
        self::assertSame(404, $pingHostRes->getStatusCode());

        // 2. Admin GET / -> sieht beide Standorte, Cron aktiv, Update-Banner & sauber escapetes XSS
        $adminDashRes = $app->handle(
            $factory->createServerRequest('GET', 'https://ops.example.test/', ['HTTPS' => 'on', 'REMOTE_ADDR' => '127.0.0.1'])
                ->withHeader('Host', 'ops.example.test')
                ->withHeader('Accept', 'text/html')
                ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $adminSession->rawSessionToken]),
        );
        self::assertSame(200, $adminDashRes->getStatusCode());
        self::assertSame('text/html; charset=UTF-8', $adminDashRes->getHeaderLine('Content-Type'));
        self::assertSame(SecurityHeadersMiddleware::CACHE_CONTROL_NO_STORE, $adminDashRes->getHeaderLine('Cache-Control'));

        $adminDashHtml = (string) $adminDashRes->getBody();
        self::assertStringContainsString('Zuhause', $adminDashHtml);
        self::assertStringContainsString('Büro Wien', $adminDashHtml);
        self::assertStringContainsString('Cron aktiv', $adminDashHtml);
        self::assertStringContainsString('142 ms', $adminDashHtml);
        self::assertStringContainsString('Sicherheitsupdates erkannt', $adminDashHtml);
        self::assertStringContainsString('/admin/system-updates', $adminDashHtml);
        self::assertStringContainsString('Sensor &lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt; Keller', $adminDashHtml);
        self::assertStringNotContainsString('<script>alert("xss")</script>', $adminDashHtml);

        // 3. Dashboard-Filter & Suche (status=down -> nur Zuhause + Backup Pi, nicht Büro Wien)
        $filteredRes = $app->handle(
            $factory->createServerRequest('GET', 'https://ops.example.test/?status=down', ['HTTPS' => 'on', 'REMOTE_ADDR' => '127.0.0.1'])
                ->withHeader('Host', 'ops.example.test')
                ->withHeader('Accept', 'text/html')
                ->withQueryParams(['status' => 'down'])
                ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $adminSession->rawSessionToken]),
        );
        self::assertSame(200, $filteredRes->getStatusCode());
        $filteredHtml = (string) $filteredRes->getBody();
        self::assertStringContainsString('Backup Pi', $filteredHtml);
        self::assertStringNotContainsString('Büro Router', $filteredHtml);

        // 4. Viewer GET / -> sieht NUR Zuhause, KEIN Büro Wien, KEIN Update-Banner, KEINE Secrets
        $viewerDashRes = $app->handle(
            $factory->createServerRequest('GET', 'https://ops.example.test/', ['HTTPS' => 'on', 'REMOTE_ADDR' => '198.51.100.55'])
                ->withHeader('Host', 'ops.example.test')
                ->withHeader('Accept', 'text/html')
                ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $viewerSession->rawSessionToken]),
        );
        self::assertSame(200, $viewerDashRes->getStatusCode());
        $viewerDashHtml = (string) $viewerDashRes->getBody();
        self::assertStringContainsString('Zuhause', $viewerDashHtml);
        self::assertStringNotContainsString('Büro Wien', $viewerDashHtml);
        self::assertStringNotContainsString('Sicherheitsupdates erkannt', $viewerDashHtml);
        self::assertStringNotContainsString('/admin/system-updates', $viewerDashHtml);
        self::assertStringNotContainsString($locHome->getPingKey(), $viewerDashHtml);
        self::assertStringNotContainsString($devHomeUp->getPingUuid(), $viewerDashHtml);
        self::assertStringNotContainsString($devHomeUp->getPingToken(), $viewerDashHtml);

        // Auch per JSON darf Viewer kein update_banner erhalten
        $viewerDashJsonRes = $app->handle(
            $factory->createServerRequest('GET', 'https://ops.example.test/', ['HTTPS' => 'on', 'REMOTE_ADDR' => '198.51.100.55'])
                ->withHeader('Host', 'ops.example.test')
                ->withHeader('Accept', 'application/json')
                ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $viewerSession->rawSessionToken]),
        );
        self::assertSame(200, $viewerDashJsonRes->getStatusCode());
        /** @var mixed $viewerDashJson */
        $viewerDashJson = json_decode((string) $viewerDashJsonRes->getBody(), true);
        self::assertIsArray($viewerDashJson);
        self::assertArrayNotHasKey('update_banner', $viewerDashJson);

        // 5. Admin GET /locations/{locHomeId} -> zeigt Geräte, Metrik-Vorschau, Standort-Ping-Key & Pause-Steuerung
        $adminLocRes = $app->handle(
            $factory->createServerRequest('GET', 'https://ops.example.test/locations/' . $locHomeId, ['HTTPS' => 'on', 'REMOTE_ADDR' => '127.0.0.1'])
                ->withHeader('Host', 'ops.example.test')
                ->withHeader('Accept', 'text/html')
                ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $adminSession->rawSessionToken]),
        );
        self::assertSame(200, $adminLocRes->getStatusCode());
        $adminLocHtml = (string) $adminLocRes->getBody();
        self::assertStringContainsString('Keller Technikraum', $adminLocHtml);
        self::assertStringContainsString('disk_percent', $adminLocHtml);
        self::assertStringContainsString('78,5 %', $adminLocHtml);
        self::assertStringContainsString('temp_c', $adminLocHtml);
        self::assertStringContainsString('42 °C', $adminLocHtml);
        self::assertStringContainsString($locHome->getPingKey(), $adminLocHtml);
        self::assertStringContainsString('/locations/' . $locHomeId . '/pause', $adminLocHtml);
        self::assertStringContainsString('/locations/' . $locHomeId . '/rotate-key', $adminLocHtml);
        self::assertStringNotContainsString('<script>alert("xss")</script>', $adminLocHtml);

        // 6. Viewer GET /locations/{locHomeId} -> sieht Geräte & Metrik-Vorschau, aber KEINEN ping_key und KEINE Admin-Formulare
        $viewerLocRes = $app->handle(
            $factory->createServerRequest('GET', 'https://ops.example.test/locations/' . $locHomeId, ['HTTPS' => 'on', 'REMOTE_ADDR' => '198.51.100.55'])
                ->withHeader('Host', 'ops.example.test')
                ->withHeader('Accept', 'text/html')
                ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $viewerSession->rawSessionToken]),
        );
        self::assertSame(200, $viewerLocRes->getStatusCode());
        $viewerLocHtml = (string) $viewerLocRes->getBody();
        self::assertStringContainsString('Keller Technikraum', $viewerLocHtml);
        self::assertStringContainsString('78,5 %', $viewerLocHtml);
        self::assertStringNotContainsString($locHome->getPingKey(), $viewerLocHtml);
        self::assertStringNotContainsString('/rotate-key', $viewerLocHtml);
        self::assertStringNotContainsString('/locations/' . $locHomeId . '/pause', $viewerLocHtml);
        self::assertStringNotContainsString($devHomeUp->getPingUuid(), $viewerLocHtml);
        self::assertStringNotContainsString($devHomeUp->getPingToken(), $viewerLocHtml);

        // 7. Viewer GET fremder Standort -> 403 Forbidden (IDOR-Schutz, ASVS V8.2.2)
        $viewerForeignRes = $app->handle(
            $factory->createServerRequest('GET', 'https://ops.example.test/locations/' . $locOfficeId, ['HTTPS' => 'on', 'REMOTE_ADDR' => '198.51.100.55'])
                ->withHeader('Host', 'ops.example.test')
                ->withHeader('Accept', 'text/html')
                ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $viewerSession->rawSessionToken]),
        );
        self::assertSame(403, $viewerForeignRes->getStatusCode());

        // 8. Admin pausiert Standort per HTML-Formular (PRG-Redirect 303 -> ?notice=paused)
        $pauseFormRes = $app->handle(
            $factory->createServerRequest('POST', 'https://ops.example.test/locations/' . $locHomeId . '/pause', ['HTTPS' => 'on', 'REMOTE_ADDR' => '127.0.0.1'])
                ->withHeader('Host', 'ops.example.test')
                ->withHeader('Accept', 'text/html')
                ->withHeader('Origin', 'https://ops.example.test')
                ->withHeader('Sec-Fetch-Site', 'same-origin')
                ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $adminSession->rawSessionToken])
                ->withParsedBody([
                    '_csrf' => $adminSession->session->getCsrfToken(),
                    'is_paused' => '1',
                    'pause_preset' => '4h',
                ]),
        );
        self::assertSame(303, $pauseFormRes->getStatusCode());
        self::assertSame('/locations/' . $locHomeId . '?notice=paused', $pauseFormRes->getHeaderLine('Location'));

        $pausedLocRes = $app->handle(
            $factory->createServerRequest('GET', 'https://ops.example.test/locations/' . $locHomeId, ['HTTPS' => 'on', 'REMOTE_ADDR' => '127.0.0.1'])
                ->withHeader('Host', 'ops.example.test')
                ->withHeader('Accept', 'text/html')
                ->withQueryParams(['notice' => 'paused'])
                ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $adminSession->rawSessionToken]),
        );
        self::assertSame(200, $pausedLocRes->getStatusCode());
        $pausedLocHtml = (string) $pausedLocRes->getBody();
        self::assertStringContainsString('Überwachung fortsetzen', $pausedLocHtml);
        self::assertStringContainsString('Standort-Wartungsmodus (Pause) wurde aktiviert.', $pausedLocHtml);
    }
}
