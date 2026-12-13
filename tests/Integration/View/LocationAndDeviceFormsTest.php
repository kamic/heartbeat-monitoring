<?php

declare(strict_types=1);

namespace App\Tests\Integration\View;

use App\Application\Service\Device\DeviceService;
use App\Application\Service\Location\LocationService;
use App\Application\Service\SessionService;
use App\Bootstrap\ApplicationFactory;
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
use Slim\Psr7\Factory\ServerRequestFactory;
use Slim\Psr7\Factory\StreamFactory;

/**
 * HTTP-Integrationstests für Standort- & Geräte-Formulare, Live-Auto-Slug, Cron-Übersetzer & CSRF (T6.4).
 *
 * Verifiziert OWASP ASVS 5.0.0:
 * - V2.2.1 / V2.2.2: Strikte serverseitige Validierung von Standort-, Zeitplan-, Grace- & Filter-Eingaben (422 mit Eingabe-Erhalt)
 * - V3.5.1: CSRF-Synchronizer-Token-Prüfung auf allen Formular- & AJAX-POST-Endpunkten (fehlend/ungültig = 403)
 * - V8.2.1 / V8.2.2: Formular- & Verwaltungsrouten strikt Admin-exklusiv (Viewer = 403)
 */
final class LocationAndDeviceFormsTest extends TestCase
{
    public function testLocationAndDeviceFormsCsrfSlugDuplicateAndCronPreviewEndToEnd(): void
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

        $now = new DateTimeImmutable('now', new DateTimeZone('UTC'));

        $admin = new User('admin_forms', 'admin.forms@example.test', $passwordService->hash('AdminFormsPass#2026'), UserRole::Admin, $now);
        $admin->setMustSetupMfa(false, $now);
        $viewer = new User('viewer_forms', 'viewer.forms@example.test', $passwordService->hash('ViewerFormsPass#2026'), UserRole::Viewer, $now);
        $viewer->setMustSetupMfa(false, $now);
        $em->persist($admin);
        $em->persist($viewer);
        $em->flush();

        $existingLoc = $locationService->create($admin, 'Zuhause', '127.0.0.1', $now);
        $existingLocId = $existingLoc->getId();
        self::assertNotNull($existingLocId);
        $viewer->assignLocation($existingLoc);
        $em->flush();

        $adminSession = $sessionService->createSession($admin, '127.0.0.1', 'PHPUnit-Admin', true, $now);
        $viewerSession = $sessionService->createSession($viewer, '198.51.100.40', 'PHPUnit-Viewer', true, $now);
        $adminCsrf = $adminSession->session->getCsrfToken();
        $factory = new ServerRequestFactory();

        // 1. Viewer darf keine Admin-Formulare oder Slug-Vorschläge aufrufen (403)
        foreach (['/locations/new', '/locations/' . $existingLocId . '/edit', '/devices/new'] as $path) {
            $viewerRes = $app->handle(
                $factory->createServerRequest('GET', 'https://ops.example.test' . $path, ['HTTPS' => 'on', 'REMOTE_ADDR' => '198.51.100.40'])
                    ->withHeader('Host', 'ops.example.test')
                    ->withHeader('Accept', 'text/html')
                    ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $viewerSession->rawSessionToken]),
            );
            self::assertSame(403, $viewerRes->getStatusCode(), 'Viewer muss 403 auf ' . $path . ' erhalten.');
        }

        // 2. Admin GET /locations/new & POST /locations (ohne CSRF = 403, ungültig = 422, gültig = 303 PRG)
        $locNewRes = $app->handle(
            $factory->createServerRequest('GET', 'https://ops.example.test/locations/new', ['HTTPS' => 'on', 'REMOTE_ADDR' => '127.0.0.1'])
                ->withHeader('Host', 'ops.example.test')
                ->withHeader('Accept', 'text/html')
                ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $adminSession->rawSessionToken]),
        );
        self::assertSame(200, $locNewRes->getStatusCode());
        $locNewHtml = (string) $locNewRes->getBody();
        self::assertStringContainsString('Neuen Standort anlegen', $locNewHtml);
        self::assertStringContainsString('name="_csrf"', $locNewHtml);

        // Ohne CSRF -> 403 (ASVS V3.5.1)
        $locNoCsrfRes = $app->handle(
            $factory->createServerRequest('POST', 'https://ops.example.test/locations', ['HTTPS' => 'on', 'REMOTE_ADDR' => '127.0.0.1'])
                ->withHeader('Host', 'ops.example.test')
                ->withHeader('Accept', 'text/html')
                ->withHeader('Origin', 'https://ops.example.test')
                ->withHeader('Sec-Fetch-Site', 'same-origin')
                ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $adminSession->rawSessionToken])
                ->withParsedBody(['name' => 'Büro Wien']),
        );
        self::assertSame(403, $locNoCsrfRes->getStatusCode());

        // Zu kurzer Standortname -> 422 HTML mit Fehler & erhaltenem Input
        $locInvalidRes = $app->handle(
            $factory->createServerRequest('POST', 'https://ops.example.test/locations', ['HTTPS' => 'on', 'REMOTE_ADDR' => '127.0.0.1'])
                ->withHeader('Host', 'ops.example.test')
                ->withHeader('Accept', 'text/html')
                ->withHeader('Origin', 'https://ops.example.test')
                ->withHeader('Sec-Fetch-Site', 'same-origin')
                ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $adminSession->rawSessionToken])
                ->withParsedBody(['_csrf' => $adminCsrf, 'name' => 'X']),
        );
        self::assertSame(422, $locInvalidRes->getStatusCode());
        $locInvalidHtml = (string) $locInvalidRes->getBody();
        self::assertStringContainsString('alert--danger', $locInvalidHtml);
        self::assertStringContainsString('value="X"', $locInvalidHtml);

        // Gültiger Standort -> 303 PRG & Edit-Formular testen
        $locCreateRes = $app->handle(
            $factory->createServerRequest('POST', 'https://ops.example.test/locations', ['HTTPS' => 'on', 'REMOTE_ADDR' => '127.0.0.1'])
                ->withHeader('Host', 'ops.example.test')
                ->withHeader('Accept', 'text/html')
                ->withHeader('Origin', 'https://ops.example.test')
                ->withHeader('Sec-Fetch-Site', 'same-origin')
                ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $adminSession->rawSessionToken])
                ->withParsedBody(['_csrf' => $adminCsrf, 'name' => 'Büro Wien']),
        );
        self::assertSame(303, $locCreateRes->getStatusCode());
        self::assertMatchesRegularExpression('#^/locations/\d+\?notice=created$#', $locCreateRes->getHeaderLine('Location'));

        $locEditRes = $app->handle(
            $factory->createServerRequest('GET', 'https://ops.example.test/locations/' . $existingLocId . '/edit', ['HTTPS' => 'on', 'REMOTE_ADDR' => '127.0.0.1'])
                ->withHeader('Host', 'ops.example.test')
                ->withHeader('Accept', 'text/html')
                ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $adminSession->rawSessionToken]),
        );
        self::assertSame(200, $locEditRes->getStatusCode());
        self::assertStringContainsString('value="Zuhause"', (string) $locEditRes->getBody());

        // 3. Admin GET /devices/new?location_id=... -> rendert Cron-Cheatsheet, Vorschau, Filter-Editor & forms.js
        $devNewRes = $app->handle(
            $factory->createServerRequest('GET', 'https://ops.example.test/devices/new?location_id=' . $existingLocId, ['HTTPS' => 'on', 'REMOTE_ADDR' => '127.0.0.1'])
                ->withHeader('Host', 'ops.example.test')
                ->withHeader('Accept', 'text/html')
                ->withQueryParams(['location_id' => (string) $existingLocId])
                ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $adminSession->rawSessionToken]),
        );
        self::assertSame(200, $devNewRes->getStatusCode());
        $devNewHtml = (string) $devNewRes->getBody();
        self::assertStringContainsString('Neues Gerät anlegen', $devNewHtml);
        self::assertStringContainsString('data-cron-preset="*/5 * * * *"', $devNewHtml);
        self::assertStringContainsString('Täglich um 03:00 Uhr', $devNewHtml);
        self::assertStringContainsString('/assets/js/forms.js', $devNewHtml);
        self::assertStringContainsString('data-slug-endpoint="/devices/suggest-slug"', $devNewHtml);
        self::assertStringContainsString('data-cron-preview-endpoint="/schedule/preview"', $devNewHtml);

        // 4. POST /devices ohne CSRF -> 403 (ASVS V3.5.1)
        $devNoCsrfRes = $app->handle(
            $factory->createServerRequest('POST', 'https://ops.example.test/devices', ['HTTPS' => 'on', 'REMOTE_ADDR' => '127.0.0.1'])
                ->withHeader('Host', 'ops.example.test')
                ->withHeader('Accept', 'text/html')
                ->withHeader('Origin', 'https://ops.example.test')
                ->withHeader('Sec-Fetch-Site', 'same-origin')
                ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $adminSession->rawSessionToken])
                ->withParsedBody([
                    'location_id' => (string) $existingLocId,
                    'name' => 'Büro NAS',
                    'schedule_type' => 'simple',
                    'interval_value' => '2',
                    'interval_unit' => 'hours',
                ]),
        );
        self::assertSame(403, $devNoCsrfRes->getStatusCode());

        // 5. POST /devices mit CSRF, Simple-Intervall (2 Stunden), Grace (15 Min.), Auto-Slug & strukturierten Filterregeln
        $devCreateRes = $app->handle(
            $factory->createServerRequest('POST', 'https://ops.example.test/devices', ['HTTPS' => 'on', 'REMOTE_ADDR' => '127.0.0.1'])
                ->withHeader('Host', 'ops.example.test')
                ->withHeader('Accept', 'text/html')
                ->withHeader('Origin', 'https://ops.example.test')
                ->withHeader('Sec-Fetch-Site', 'same-origin')
                ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $adminSession->rawSessionToken])
                ->withParsedBody([
                    '_csrf' => $adminCsrf,
                    'location_id' => (string) $existingLocId,
                    'name' => 'Büro NAS',
                    'placement' => 'Keller Rack 1',
                    'slug' => '',
                    'description' => 'Nächtliches Backup-NAS',
                    'schedule_type' => 'simple',
                    'interval_value' => '2',
                    'interval_unit' => 'hours',
                    'grace_value' => '15',
                    'grace_unit' => 'minutes',
                    'filter_only_post' => '1',
                    'filter_subject_keywords_fail' => "FAILED\nERROR",
                    'filter_subject_keywords_success' => 'SUCCESS',
                    'filter_subject_keywords_start' => '',
                    'filter_body_keywords_fail' => 'CRITICAL',
                    'filter_body_keywords_success' => "OK\nDONE",
                    'filter_body_keywords_start' => '',
                    'filter_allowed_senders' => "backup@example.org\n@nas.example.org",
                ]),
        );
        self::assertSame(303, $devCreateRes->getStatusCode());
        $createdLocation = $devCreateRes->getHeaderLine('Location');
        self::assertMatchesRegularExpression('#^/devices/(\d+)\?notice=created$#', $createdLocation);
        preg_match('#^/devices/(\d+)\?notice=created$#', $createdLocation, $matches);
        $deviceId = (int) ($matches[1] ?? 0);
        self::assertGreaterThan(0, $deviceId);

        $em->clear();
        $createdDevice = $deviceService->getForUser($admin, $deviceId, '127.0.0.1');
        self::assertSame('buero-nas', $createdDevice->getSlug());
        self::assertSame(ScheduleType::Simple, $createdDevice->getScheduleType());
        self::assertSame(7200, $createdDevice->getIntervalSeconds());
        self::assertSame(900, $createdDevice->getGraceSeconds());
        $filterRulesJson = $createdDevice->getFilterRulesJson();
        self::assertNotNull($filterRulesJson);
        /** @var mixed $decodedRules */
        $decodedRules = json_decode($filterRulesJson, true);
        self::assertIsArray($decodedRules);
        self::assertTrue($decodedRules['only_post'] ?? false);
        self::assertSame(['FAILED', 'ERROR'], $decodedRules['subject_keywords_fail'] ?? null);
        self::assertSame(['OK', 'DONE'], $decodedRules['body_keywords_success'] ?? null);
        self::assertSame(['backup@example.org', '@nas.example.org'], $decodedRules['allowed_senders'] ?? null);

        // 6. Auto-Slug-Duplikat-Servercheck (`POST /devices/suggest-slug`) mit & ohne `exclude_device_id`
        $slugNoCsrfRes = $app->handle(
            $factory->createServerRequest('POST', 'https://ops.example.test/devices/suggest-slug', ['HTTPS' => 'on', 'REMOTE_ADDR' => '127.0.0.1'])
                ->withHeader('Host', 'ops.example.test')
                ->withHeader('Accept', 'application/json')
                ->withHeader('Origin', 'https://ops.example.test')
                ->withHeader('Sec-Fetch-Site', 'same-origin')
                ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $adminSession->rawSessionToken])
                ->withParsedBody(['location_id' => $existingLocId, 'name' => 'Büro NAS']),
        );
        self::assertSame(403, $slugNoCsrfRes->getStatusCode());

        $slugDupRes = $app->handle(
            $factory->createServerRequest('POST', 'https://ops.example.test/devices/suggest-slug', ['HTTPS' => 'on', 'REMOTE_ADDR' => '127.0.0.1'])
                ->withHeader('Host', 'ops.example.test')
                ->withHeader('Accept', 'application/json')
                ->withHeader('X-CSRF-Token', $adminCsrf)
                ->withHeader('Origin', 'https://ops.example.test')
                ->withHeader('Sec-Fetch-Site', 'same-origin')
                ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $adminSession->rawSessionToken])
                ->withParsedBody(['location_id' => $existingLocId, 'name' => 'Büro NAS']),
        );
        self::assertSame(200, $slugDupRes->getStatusCode());
        /** @var mixed $slugDupJson */
        $slugDupJson = json_decode((string) $slugDupRes->getBody(), true);
        self::assertIsArray($slugDupJson);
        self::assertSame('buero-nas', $slugDupJson['base_slug'] ?? null);
        self::assertSame('buero-nas-2', $slugDupJson['suggested_slug'] ?? null);
        self::assertTrue($slugDupJson['is_duplicate'] ?? false);

        // Mit eigenem `exclude_device_id` darf derselbe Slug nicht als Dublette gelten
        $slugSelfRes = $app->handle(
            $factory->createServerRequest('POST', 'https://ops.example.test/devices/suggest-slug', ['HTTPS' => 'on', 'REMOTE_ADDR' => '127.0.0.1'])
                ->withHeader('Host', 'ops.example.test')
                ->withHeader('Accept', 'application/json')
                ->withHeader('X-CSRF-Token', $adminCsrf)
                ->withHeader('Origin', 'https://ops.example.test')
                ->withHeader('Sec-Fetch-Site', 'same-origin')
                ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $adminSession->rawSessionToken])
                ->withParsedBody([
                    'location_id' => $existingLocId,
                    'name' => 'Büro NAS',
                    'exclude_device_id' => $deviceId,
                ]),
        );
        self::assertSame(200, $slugSelfRes->getStatusCode());
        /** @var mixed $slugSelfJson */
        $slugSelfJson = json_decode((string) $slugSelfRes->getBody(), true);
        self::assertIsArray($slugSelfJson);
        self::assertFalse($slugSelfJson['is_duplicate'] ?? true);

        // Regression B-009: Echter Browser-JSON-Request (`Content-Type: application/json`, ohne `withParsedBody()`)
        $streamFactory = new StreamFactory();
        $slugRawJsonPayload = json_encode(
            ['location_id' => $existingLocId, 'name' => 'Neuer Backup Server'],
            JSON_THROW_ON_ERROR,
        );
        $slugRawJsonRes = $app->handle(
            $factory->createServerRequest('POST', 'https://ops.example.test/devices/suggest-slug', ['HTTPS' => 'on', 'REMOTE_ADDR' => '127.0.0.1'])
                ->withHeader('Host', 'ops.example.test')
                ->withHeader('Accept', 'application/json')
                ->withHeader('Content-Type', 'application/json; charset=UTF-8')
                ->withHeader('X-CSRF-Token', $adminCsrf)
                ->withHeader('Origin', 'https://ops.example.test')
                ->withHeader('Sec-Fetch-Site', 'same-origin')
                ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $adminSession->rawSessionToken])
                ->withBody($streamFactory->createStream($slugRawJsonPayload)),
        );
        self::assertSame(200, $slugRawJsonRes->getStatusCode());
        /** @var mixed $slugRawJson */
        $slugRawJson = json_decode((string) $slugRawJsonRes->getBody(), true);
        self::assertIsArray($slugRawJson);
        self::assertSame('neuer-backup-server', $slugRawJson['base_slug'] ?? null);
        self::assertSame('neuer-backup-server', $slugRawJson['suggested_slug'] ?? null);
        self::assertFalse($slugRawJson['is_duplicate'] ?? true);

        // Regression B-009: Auch `/schedule/preview` muss echte Raw-JSON-Requests ohne `withParsedBody()` verarbeiten
        $cronRawJsonPayload = json_encode(
            ['expression' => '30 8 * * 1-5', 'timezone' => 'Europe/Vienna', 'count' => 3],
            JSON_THROW_ON_ERROR,
        );
        $cronRawJsonRes = $app->handle(
            $factory->createServerRequest('POST', 'https://ops.example.test/schedule/preview', ['HTTPS' => 'on', 'REMOTE_ADDR' => '127.0.0.1'])
                ->withHeader('Host', 'ops.example.test')
                ->withHeader('Accept', 'application/json')
                ->withHeader('Content-Type', 'application/json; charset=UTF-8')
                ->withHeader('X-CSRF-Token', $adminCsrf)
                ->withHeader('Origin', 'https://ops.example.test')
                ->withHeader('Sec-Fetch-Site', 'same-origin')
                ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $adminSession->rawSessionToken])
                ->withBody($streamFactory->createStream($cronRawJsonPayload)),
        );
        self::assertSame(200, $cronRawJsonRes->getStatusCode());
        /** @var mixed $cronRawJson */
        $cronRawJson = json_decode((string) $cronRawJsonRes->getBody(), true);
        self::assertIsArray($cronRawJson);
        self::assertSame('30 8 * * 1-5', $cronRawJson['expression'] ?? null);
        self::assertIsArray($cronRawJson['upcoming_runs'] ?? null);
        self::assertCount(3, $cronRawJson['upcoming_runs']);

        // 7. Live-Cron-Übersetzer (`POST /schedule/preview`) mit & ohne CSRF sowie Fehlerfall
        $cronNoCsrfRes = $app->handle(
            $factory->createServerRequest('POST', 'https://ops.example.test/schedule/preview', ['HTTPS' => 'on', 'REMOTE_ADDR' => '127.0.0.1'])
                ->withHeader('Host', 'ops.example.test')
                ->withHeader('Accept', 'application/json')
                ->withHeader('Origin', 'https://ops.example.test')
                ->withHeader('Sec-Fetch-Site', 'same-origin')
                ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $adminSession->rawSessionToken])
                ->withParsedBody(['expression' => '30 8 * * 1-5', 'timezone' => 'Europe/Vienna', 'count' => 5]),
        );
        self::assertSame(403, $cronNoCsrfRes->getStatusCode());

        $cronOkRes = $app->handle(
            $factory->createServerRequest('POST', 'https://ops.example.test/schedule/preview', ['HTTPS' => 'on', 'REMOTE_ADDR' => '127.0.0.1'])
                ->withHeader('Host', 'ops.example.test')
                ->withHeader('Accept', 'application/json')
                ->withHeader('X-CSRF-Token', $adminCsrf)
                ->withHeader('Origin', 'https://ops.example.test')
                ->withHeader('Sec-Fetch-Site', 'same-origin')
                ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $adminSession->rawSessionToken])
                ->withParsedBody(['expression' => '30 8 * * 1-5', 'timezone' => 'Europe/Vienna', 'count' => 5]),
        );
        self::assertSame(200, $cronOkRes->getStatusCode());
        /** @var mixed $cronOkJson */
        $cronOkJson = json_decode((string) $cronOkRes->getBody(), true);
        self::assertIsArray($cronOkJson);
        self::assertSame('Montag bis Freitag um 08:30 Uhr', $cronOkJson['description_de'] ?? null);
        self::assertIsArray($cronOkJson['upcoming_runs'] ?? null);
        self::assertCount(5, $cronOkJson['upcoming_runs']);

        $cronBadRes = $app->handle(
            $factory->createServerRequest('POST', 'https://ops.example.test/schedule/preview', ['HTTPS' => 'on', 'REMOTE_ADDR' => '127.0.0.1'])
                ->withHeader('Host', 'ops.example.test')
                ->withHeader('Accept', 'application/json')
                ->withHeader('X-CSRF-Token', $adminCsrf)
                ->withHeader('Origin', 'https://ops.example.test')
                ->withHeader('Sec-Fetch-Site', 'same-origin')
                ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $adminSession->rawSessionToken])
                ->withParsedBody(['expression' => '99 99 * * *', 'timezone' => 'Europe/Vienna']),
        );
        self::assertSame(422, $cronBadRes->getStatusCode());

        // 8. Edit-Formular (`GET /devices/{id}/edit`) lädt bestehende Werte, Update auf Cron + ungültiger Cron = 422 HTML
        $devEditRes = $app->handle(
            $factory->createServerRequest('GET', 'https://ops.example.test/devices/' . $deviceId . '/edit', ['HTTPS' => 'on', 'REMOTE_ADDR' => '127.0.0.1'])
                ->withHeader('Host', 'ops.example.test')
                ->withHeader('Accept', 'text/html')
                ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $adminSession->rawSessionToken]),
        );
        self::assertSame(200, $devEditRes->getStatusCode());
        $devEditHtml = (string) $devEditRes->getBody();
        self::assertStringContainsString('value="Büro NAS"', $devEditHtml);
        self::assertStringContainsString('value="buero-nas"', $devEditHtml);
        self::assertStringContainsString('value="2"', $devEditHtml);
        self::assertStringContainsString('value="15"', $devEditHtml);
        self::assertStringContainsString('backup@example.org', $devEditHtml);

        // Ungültiger Cron beim HTML-Submit -> 422 HTML mit erhaltenem (escaped) Namen
        $devBadUpdateRes = $app->handle(
            $factory->createServerRequest('POST', 'https://ops.example.test/devices/' . $deviceId, ['HTTPS' => 'on', 'REMOTE_ADDR' => '127.0.0.1'])
                ->withHeader('Host', 'ops.example.test')
                ->withHeader('Accept', 'text/html')
                ->withHeader('Origin', 'https://ops.example.test')
                ->withHeader('Sec-Fetch-Site', 'same-origin')
                ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $adminSession->rawSessionToken])
                ->withParsedBody([
                    '_csrf' => $adminCsrf,
                    'location_id' => (string) $existingLocId,
                    'name' => 'Büro <b>NAS</b>',
                    'slug' => 'buero-nas',
                    'schedule_type' => 'cron',
                    'cron_expression' => '99 99 * * *',
                    'cron_timezone' => 'Europe/Vienna',
                    'grace_value' => '10',
                    'grace_unit' => 'minutes',
                ]),
        );
        self::assertSame(422, $devBadUpdateRes->getStatusCode());
        $devBadUpdateHtml = (string) $devBadUpdateRes->getBody();
        self::assertStringContainsString('alert--danger', $devBadUpdateHtml);
        self::assertStringContainsString('Büro &lt;b&gt;NAS&lt;/b&gt;', $devBadUpdateHtml);
        self::assertStringNotContainsString('<b>NAS</b>', $devBadUpdateHtml);

        // Gültiges Update auf Cron-Modus (und Entfernen der Filterregeln)
        $devCronUpdateRes = $app->handle(
            $factory->createServerRequest('POST', 'https://ops.example.test/devices/' . $deviceId, ['HTTPS' => 'on', 'REMOTE_ADDR' => '127.0.0.1'])
                ->withHeader('Host', 'ops.example.test')
                ->withHeader('Accept', 'text/html')
                ->withHeader('Origin', 'https://ops.example.test')
                ->withHeader('Sec-Fetch-Site', 'same-origin')
                ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $adminSession->rawSessionToken])
                ->withParsedBody([
                    '_csrf' => $adminCsrf,
                    'location_id' => (string) $existingLocId,
                    'name' => 'Büro NAS Cron',
                    'slug' => 'buero-nas',
                    'schedule_type' => 'cron',
                    'cron_expression' => '0 3 * * 1-5',
                    'cron_timezone' => 'Europe/Vienna',
                    'grace_value' => '10',
                    'grace_unit' => 'minutes',
                    'filter_subject_keywords_fail' => '',
                    'filter_subject_keywords_success' => '',
                    'filter_subject_keywords_start' => '',
                    'filter_body_keywords_fail' => '',
                    'filter_body_keywords_success' => '',
                    'filter_body_keywords_start' => '',
                    'filter_allowed_senders' => '',
                ]),
        );
        self::assertSame(303, $devCronUpdateRes->getStatusCode());
        self::assertSame('/devices/' . $deviceId . '?notice=updated', $devCronUpdateRes->getHeaderLine('Location'));

        $em->clear();
        $updatedDevice = $deviceService->getForUser($admin, $deviceId, '127.0.0.1');
        self::assertSame('Büro NAS Cron', $updatedDevice->getName());
        self::assertSame(ScheduleType::Cron, $updatedDevice->getScheduleType());
        self::assertSame('0 3 * * 1-5', $updatedDevice->getCronExpression());
        self::assertSame('Europe/Vienna', $updatedDevice->getCronTimezone());
        self::assertSame(600, $updatedDevice->getGraceSeconds());
        self::assertNull($updatedDevice->getFilterRulesJson());

        // 9. Lokales JS-Modul `forms.js` enthält erwartete CSRF- & Live-Hooks
        $formsJs = file_get_contents($config->rootPath . '/public/assets/js/forms.js');
        self::assertIsString($formsJs);
        self::assertStringContainsString('X-CSRF-Token', $formsJs);
        self::assertStringContainsString('/devices/suggest-slug', $formsJs);
        self::assertStringContainsString('/schedule/preview', $formsJs);
        self::assertStringContainsString('.textContent', $formsJs);
    }
}
