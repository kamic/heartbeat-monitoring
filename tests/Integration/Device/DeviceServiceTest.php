<?php

declare(strict_types=1);

namespace App\Tests\Integration\Device;

use App\Application\Security\AuthorizationException;
use App\Application\Service\Device\DeviceInput;
use App\Application\Service\Device\DeviceNotFoundException;
use App\Application\Service\Device\DeviceService;
use App\Application\Service\Device\DeviceValidationException;
use App\Application\Service\Location\LocationService;
use App\Application\Service\SessionService;
use App\Bootstrap\ApplicationFactory;
use App\Domain\Entity\User;
use App\Domain\Enum\DeviceStatus;
use App\Domain\Enum\ScheduleType;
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
use Slim\Psr7\Factory\ServerRequestFactory;

/**
 * Integrationstests für T3.3: Geräte-Service & Controller (`DeviceService`, `DeviceController`).
 *
 * Verifiziert OWASP ASVS 5.0.0 V2.2.1–V2.2.3, V8.2.2, V8.2.3, V11.5.1 und V15.3.3:
 * - Auto-Slug-Normalisierung (`ä→ae`, etc.) & Dubletten-Auflösung (`-2`, `-3`) pro Standort
 * - Validierung von Intervall-, Grace-Time-, Cron- und Filter-Regel-Grenzen
 * - Eindeutige UUIDv4 + 128-Bit `ping_token` inkl. Rotation ohne Audit-Log-Leak
 * - Pause-Modus (Gerät & vererbte Standort-Pause)
 * - Mass-Assignment-, BOPLA- und IDOR-Schutz (Admin vs. Viewer)
 */
final class DeviceServiceTest extends TestCase
{
    public function testAutoSlugDeduplicationTokensValidationFilterRulesAndPauseInheritance(): void
    {
        $config = TestDatabaseFactory::createTestConfig(singleHostMode: false, requireHttps: true);
        $app = ApplicationFactory::create($config);
        $container = $app->getContainer();

        /** @var EntityManagerInterface $em */
        $em = $container->get(EntityManagerInterface::class);
        MigrationRunnerFactory::migrate($em, $config->rootPath . '/migrations', 'latest');

        /** @var Connection $connection */
        $connection = $container->get(Connection::class);
        /** @var PasswordService $passwordService */
        $passwordService = $container->get(PasswordService::class);
        /** @var LocationService $locationService */
        $locationService = $container->get(LocationService::class);
        /** @var DeviceService $deviceService */
        $deviceService = $container->get(DeviceService::class);

        $t0 = new DateTimeImmutable('2026-12-08 11:00:00', new DateTimeZone('UTC'));
        $admin = new User('admin', 'admin@example.test', $passwordService->hash('AdminSecurePass#2026'), UserRole::Admin, $t0);
        $admin->setMustSetupMfa(false, $t0);
        $em->persist($admin);
        $em->flush();

        $loc1 = $locationService->create($admin, 'Wien RZ1', '198.51.100.1', $t0);
        $loc2 = $locationService->create($admin, 'Graz RZ2', '198.51.100.1', $t0);
        $loc1Id = $loc1->getId();
        $loc2Id = $loc2->getId();
        self::assertNotNull($loc1Id);
        self::assertNotNull($loc2Id);

        // 1. Auto-Slug mit Umlauten & Dubletten-Auflösung (-2, -3) im selben Standort
        $d1 = $deviceService->create($admin, new DeviceInput(
            locationId: $loc1Id,
            name: 'Büro-NAS Großspeicher',
            placement: 'Rack A, HE 4',
            description: "Haupt-Backup-NAS\nZweite Zeile",
            scheduleType: ScheduleType::Simple,
            intervalSeconds: 3600,
            graceSeconds: 300,
            filterRules: [
                'only_post' => true,
                'subject_keywords_fail' => ['ERROR', 'FATAL'],
                'allowed_senders' => ['backup@example.test', '@trusted.example'],
            ],
        ), '198.51.100.1', $t0);

        $d2 = $deviceService->create($admin, new DeviceInput(
            locationId: $loc1Id,
            name: 'Büro-NAS Großspeicher',
        ), '198.51.100.1', $t0);

        $d3 = $deviceService->create($admin, new DeviceInput(
            locationId: $loc1Id,
            name: 'Büro-NAS Großspeicher',
        ), '198.51.100.1', $t0);

        // Im ANDEREN Standort darf derselbe Basis-Slug wieder ohne Suffix vergeben werden!
        $dOtherLoc = $deviceService->create($admin, new DeviceInput(
            locationId: $loc2Id,
            name: 'Büro-NAS Großspeicher',
        ), '198.51.100.1', $t0);

        self::assertSame('buero-nas-grossspeicher', $d1->getSlug());
        self::assertSame('buero-nas-grossspeicher-2', $d2->getSlug());
        self::assertSame('buero-nas-grossspeicher-3', $d3->getSlug());
        self::assertSame('buero-nas-grossspeicher', $dOtherLoc->getSlug());

        // Live-Slug-Vorschlag meldet Dublette + nächsten freien Suffix (-4)
        $suggestion = $deviceService->suggestSlug($admin, $loc1Id, 'Büro-NAS Großspeicher');
        self::assertTrue($suggestion['is_duplicate']);
        self::assertSame('buero-nas-grossspeicher', $suggestion['base_slug']);
        self::assertSame('buero-nas-grossspeicher-4', $suggestion['suggested_slug']);

        // Manuell angegebener doppelter Slug im selben Standort wird abgelehnt
        try {
            $deviceService->create($admin, new DeviceInput(
                locationId: $loc1Id,
                name: 'Neues Gerät',
                slug: 'buero-nas-grossspeicher',
            ), '198.51.100.1', $t0);
            self::fail('Manueller doppelter Slug hätte abgelehnt werden müssen.');
        } catch (DeviceValidationException) {
            // Erwartet
        }

        // 2. UUIDv4 & 128-Bit Ping-Token + Lookups + Rotation ohne Secret-Leak im Audit-Log
        self::assertMatchesRegularExpression('/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/', $d1->getPingUuid());
        self::assertMatchesRegularExpression('/^[A-Za-z0-9_-]{22}$/', $d1->getPingToken());
        self::assertSame($d1->getId(), $deviceService->findByPingUuid($d1->getPingUuid())?->getId());
        self::assertSame($d1->getId(), $deviceService->findByPingToken($d1->getPingToken())?->getId());
        self::assertSame($d1->getId(), $deviceService->findByLocationPingKeyAndSlug($loc1->getPingKey(), $d1->getSlug())?->getId());

        $d1Id = $d1->getId();
        self::assertNotNull($d1Id);
        $oldToken = $d1->getPingToken();
        $rotated = $deviceService->rotatePingToken($admin, $d1Id, '198.51.100.1', $t0->modify('+5 seconds'));
        $newToken = $rotated->getPingToken();

        self::assertNotSame($oldToken, $newToken);
        self::assertNull($deviceService->findByPingToken($oldToken));
        self::assertSame($d1Id, $deviceService->findByPingToken($newToken)?->getId());

        $auditDetails = $connection->fetchFirstColumn("SELECT details_json FROM audit_logs WHERE event_type IN ('device.created', 'device.ping_token.rotated')");
        foreach ($auditDetails as $row) {
            $str = is_string($row) ? $row : '';
            self::assertStringNotContainsString($oldToken, $str);
            self::assertStringNotContainsString($newToken, $str);
            self::assertStringNotContainsString($d1->getPingUuid(), $str);
        }

        // 3. Validierung Intervall-/Grace-/Filter-Grenzen (ASVS V2.2.1–V2.2.3)
        try {
            $deviceService->create($admin, new DeviceInput(
                locationId: $loc1Id,
                name: 'Zu schnell',
                scheduleType: ScheduleType::Simple,
                intervalSeconds: 30, // < 60s
                graceSeconds: -5,    // < 0s
            ), '198.51.100.1', $t0);
            self::fail('Ungültiges Intervall/Grace hätte abgelehnt werden müssen.');
        } catch (DeviceValidationException $e) {
            self::assertGreaterThanOrEqual(2, count($e->getErrors()));
        }

        try {
            $deviceService->create($admin, new DeviceInput(
                locationId: $loc1Id,
                name: 'Kaputte Filter',
                filterRules: ['unknown_key' => true],
            ), '198.51.100.1', $t0);
            self::fail('Unbekannte Filter-Keys hätten abgelehnt werden müssen.');
        } catch (DeviceValidationException) {
            // Erwartet
        }

        try {
            $deviceService->create($admin, new DeviceInput(
                locationId: $loc1Id,
                name: 'Kaputter Absender',
                filterRules: ['allowed_senders' => ['not-an-email']],
            ), '198.51.100.1', $t0);
            self::fail('Ungültiger Absender hätte abgelehnt werden müssen.');
        } catch (DeviceValidationException) {
            // Erwartet
        }

        // 4. Update auf Cron-Zeitplan berechnet `next_due_at` bei vorhandenem `lastPingAt` automatisch neu
        $d1->setLastPingAt($t0);
        $em->flush();

        $updatedD1 = $deviceService->update($admin, $d1Id, new DeviceInput(
            locationId: $loc1Id,
            name: 'Büro-NAS Produktiv',
            placement: 'Rack A, HE 5',
            slug: 'buero-nas-grossspeicher',
            scheduleType: ScheduleType::Cron,
            intervalSeconds: null,
            cronExpression: '0 12 * * *',
            cronTimezone: 'UTC',
            graceSeconds: 600,
        ), '198.51.100.1', $t0->modify('+1 minute'));

        self::assertSame(ScheduleType::Cron, $updatedD1->getScheduleType());
        self::assertSame('2026-12-08T12:10:00Z', $updatedD1->getNextDueAt()?->format('Y-m-d\TH:i:s\Z'));

        // 5. Pause-Modus: Geräte-Pause & vererbte Standort-Pause
        self::assertFalse($deviceService->isEffectivelyPaused($updatedD1, $t0));
        $deviceService->setPause($admin, $d1Id, true, $t0->modify('+1 hour'), '198.51.100.1', $t0);
        self::assertTrue($deviceService->isEffectivelyPaused($updatedD1, $t0->modify('+30 minutes')));
        self::assertFalse($deviceService->isEffectivelyPaused($updatedD1, $t0->modify('+2 hours')));
        $deviceService->setPause($admin, $d1Id, false, null, '198.51.100.1', $t0);

        // Standort pausieren -> Gerät ist automatisch effektiv pausiert
        $locationService->setPause($admin, $loc1Id, true, null, '198.51.100.1', $t0);
        self::assertTrue($deviceService->isEffectivelyPaused($updatedD1, $t0));

        // 6. Löschen & 404
        $d3Id = $d3->getId();
        self::assertNotNull($d3Id);
        $deviceService->delete($admin, $d3Id, '198.51.100.1', $t0);

        try {
            $deviceService->getForUser($admin, $d3Id, '198.51.100.1');
            self::fail('Gelöschtes Gerät hätte DeviceNotFoundException auslösen müssen.');
        } catch (DeviceNotFoundException) {
            // Erwartet
        }
    }

    public function testHttpEndpointsMassAssignmentBoplaAndIdorProtection(): void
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
        $admin = new User('admin', 'admin@example.test', $passwordService->hash('AdminSecurePass#2026'), UserRole::Admin, $now);
        $admin->setMustSetupMfa(false, $now);
        $viewer = new User('viewer', 'viewer@example.test', $passwordService->hash('ViewerSecurePass#2026'), UserRole::Viewer, $now);
        $viewer->setMustSetupMfa(false, $now);
        $em->persist($admin);
        $em->persist($viewer);
        $em->flush();

        $loc1 = $locationService->create($admin, 'Wien', '127.0.0.1', $now);
        $loc2 = $locationService->create($admin, 'Graz', '127.0.0.1', $now);
        $loc1Id = $loc1->getId();
        $loc2Id = $loc2->getId();
        self::assertNotNull($loc1Id);
        self::assertNotNull($loc2Id);

        // Viewer darf NUR Standort 1 sehen
        $viewer->assignLocation($loc1);
        $em->flush();

        $adminSession = $sessionService->createSession($admin, '127.0.0.1', 'Admin Browser', true, $now);
        $viewerSession = $sessionService->createSession($viewer, '198.51.100.20', 'Viewer Browser', true, $now);
        $factory = new ServerRequestFactory();

        // 1. Admin legt Gerät per HTTP an inkl. Mass-Assignment-Angriff (`ping_uuid`, `ping_token`, `status`, `is_paused`)
        $createReq = $factory->createServerRequest('POST', 'https://ops.example.test/devices', ['HTTPS' => 'on', 'REMOTE_ADDR' => '127.0.0.1'])
            ->withHeader('Host', 'ops.example.test')
            ->withHeader('Accept', 'application/json')
            ->withHeader('Origin', 'https://ops.example.test')
            ->withHeader('X-CSRF-Token', $adminSession->session->getCsrfToken())
            ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $adminSession->rawSessionToken])
            ->withParsedBody([
                'location_id' => $loc1Id,
                'name' => 'Heizung Ölstand',
                'placement' => 'Keller Raum 2',
                'schedule_type' => 'simple',
                'interval_seconds' => 1800,
                'grace_seconds' => 120,
                'filter_rules' => ['only_post' => true],
                // Verbotene Mass-Assignment-Felder (müssen ignoriert werden, ASVS V15.3.3):
                'ping_uuid' => '00000000-0000-4000-8000-000000000000',
                'ping_token' => 'attacker_forged_token_1234',
                'status' => DeviceStatus::Up->value,
                'is_paused' => true,
            ]);
        $createRes = $app->handle($createReq);
        self::assertSame(201, $createRes->getStatusCode());
        /** @var mixed $createdJson */
        $createdJson = json_decode((string) $createRes->getBody(), true);
        self::assertIsArray($createdJson);
        self::assertIsArray($createdJson['device']);
        self::assertSame('heizung-oelstand', $createdJson['device']['slug']);
        self::assertSame(DeviceStatus::New->value, $createdJson['device']['status']);
        self::assertFalse($createdJson['device']['is_paused']);
        self::assertNotSame('00000000-0000-4000-8000-000000000000', $createdJson['device']['ping_uuid']);
        self::assertNotSame('attacker_forged_token_1234', $createdJson['device']['ping_token']);

        /** @var int $dev1Id */
        $dev1Id = $createdJson['device']['id'];
        /** @var string $dev1Uuid */
        $dev1Uuid = $createdJson['device']['ping_uuid'];
        /** @var string $dev1Token */
        $dev1Token = $createdJson['device']['ping_token'];

        // Gerät 2 in Standort 2 (nicht für Viewer zugewiesen)
        $dev2 = $deviceService->create($admin, new DeviceInput($loc2Id, 'Geheimer Server'), '127.0.0.1', $now);
        $dev2Id = $dev2->getId();
        self::assertNotNull($dev2Id);

        // 2. Viewer ruft GET /devices auf -> sieht NUR dev1 und NIEMALS ping_uuid/ping_token/filter_rules_json (BOPLA)
        $viewerListReq = $factory->createServerRequest('GET', 'https://ops.example.test/devices', ['HTTPS' => 'on', 'REMOTE_ADDR' => '198.51.100.20'])
            ->withHeader('Host', 'ops.example.test')
            ->withHeader('Accept', 'application/json')
            ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $viewerSession->rawSessionToken]);
        $viewerListRes = $app->handle($viewerListReq);
        self::assertSame(200, $viewerListRes->getStatusCode());
        $viewerListBody = (string) $viewerListRes->getBody();
        self::assertStringContainsString('Heizung Ölstand', $viewerListBody);
        self::assertStringNotContainsString('Geheimer Server', $viewerListBody);
        self::assertStringNotContainsString('ping_uuid', $viewerListBody);
        self::assertStringNotContainsString('ping_token', $viewerListBody);
        self::assertStringNotContainsString('filter_rules_json', $viewerListBody);
        self::assertStringNotContainsString($dev1Uuid, $viewerListBody);
        self::assertStringNotContainsString($dev1Token, $viewerListBody);

        // 3. Viewer IDOR-Prüfung: fremder Standort-Filter, fremdes Gerät & nicht-existentes Gerät -> jeweils 403
        foreach ([
            '/devices?location_id=' . $loc2Id,
            '/devices/' . $dev2Id,
            '/devices/99999',
        ] as $forbiddenPath) {
            $req = $factory->createServerRequest('GET', 'https://ops.example.test' . $forbiddenPath, ['HTTPS' => 'on', 'REMOTE_ADDR' => '198.51.100.20'])
                ->withHeader('Host', 'ops.example.test')
                ->withHeader('Accept', 'application/json')
                ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $viewerSession->rawSessionToken]);
            self::assertSame(403, $app->handle($req)->getStatusCode());
        }

        // Viewer darf keine Schreibaktionen ausführen (HTTP 403 + Service AuthorizationException)
        $viewerCreateReq = $factory->createServerRequest('POST', 'https://ops.example.test/devices', ['HTTPS' => 'on', 'REMOTE_ADDR' => '198.51.100.20'])
            ->withHeader('Host', 'ops.example.test')
            ->withHeader('Accept', 'application/json')
            ->withHeader('Origin', 'https://ops.example.test')
            ->withHeader('X-CSRF-Token', $viewerSession->session->getCsrfToken())
            ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $viewerSession->rawSessionToken])
            ->withParsedBody(['location_id' => $loc1Id, 'name' => 'Verboten']);
        self::assertSame(403, $app->handle($viewerCreateReq)->getStatusCode());

        try {
            $deviceService->create($viewer, new DeviceInput($loc1Id, 'Verboten'), '198.51.100.20', $now);
            self::fail('Viewer hätte kein Gerät anlegen dürfen.');
        } catch (AuthorizationException) {
            // Erwartet
        }

        // 4. Admin ruft /devices/suggest-slug auf -> 200
        $suggestReq = $factory->createServerRequest('POST', 'https://ops.example.test/devices/suggest-slug', ['HTTPS' => 'on', 'REMOTE_ADDR' => '127.0.0.1'])
            ->withHeader('Host', 'ops.example.test')
            ->withHeader('Accept', 'application/json')
            ->withHeader('Origin', 'https://ops.example.test')
            ->withHeader('X-CSRF-Token', $adminSession->session->getCsrfToken())
            ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $adminSession->rawSessionToken])
            ->withParsedBody(['location_id' => $loc1Id, 'name' => 'Heizung Ölstand']);
        $suggestRes = $app->handle($suggestReq);
        self::assertSame(200, $suggestRes->getStatusCode());
        /** @var mixed $suggestJson */
        $suggestJson = json_decode((string) $suggestRes->getBody(), true);
        self::assertIsArray($suggestJson);
        self::assertTrue($suggestJson['is_duplicate']);
        self::assertSame('heizung-oelstand-2', $suggestJson['suggested_slug']);

        // Admin ruft nicht-existentes Gerät auf -> 404
        $adminMissingReq = $factory->createServerRequest('GET', 'https://ops.example.test/devices/99999', ['HTTPS' => 'on', 'REMOTE_ADDR' => '127.0.0.1'])
            ->withHeader('Host', 'ops.example.test')
            ->withHeader('Accept', 'application/json')
            ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $adminSession->rawSessionToken]);
        self::assertSame(404, $app->handle($adminMissingReq)->getStatusCode());
    }
}
