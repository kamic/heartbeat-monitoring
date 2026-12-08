<?php

declare(strict_types=1);

namespace App\Tests\Integration\Location;

use App\Application\Security\AuthorizationException;
use App\Application\Service\Location\LocationNotFoundException;
use App\Application\Service\Location\LocationService;
use App\Application\Service\Location\LocationValidationException;
use App\Application\Service\SessionService;
use App\Bootstrap\ApplicationFactory;
use App\Domain\Entity\User;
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
 * Integrationstests für T3.1: Standort-Service & Controller (`LocationService`, `LocationController`).
 *
 * Verifiziert OWASP ASVS 5.0.0 V2.2.1, V2.2.2, V8.2.2, V8.2.3, V11.5.1 und V15.3.3:
 * - CRUD & strikte Namensvalidierung (Länge, Steuerzeichen, Dubletten)
 * - Eindeutiger 128-Bit-CSPRNG-`ping_key` + Rotation invalidiert alten Key sofort (ohne Key-Leak im Audit-Log)
 * - Standort-Pause / Wartungsmodus (unbegrenzt & zeitlich begrenzt)
 * - IDOR-, RBAC-, BOPLA- (`ping_key` ausgeblendet für Viewer) & Mass-Assignment-Schutz
 */
final class LocationServiceTest extends TestCase
{
    public function testLocationCrudValidationUniquePingKeyAndRotationInvalidatesOldKey(): void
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

        $t0 = new DateTimeImmutable('2026-12-08 09:00:00', new DateTimeZone('UTC'));
        $admin = new User('admin', 'admin@example.test', $passwordService->hash('AdminSecurePass#2026'), UserRole::Admin, $t0);
        $admin->setMustSetupMfa(false, $t0);
        $em->persist($admin);
        $em->flush();

        // 1. Validierung: zu kurz, zu lang, Steuerzeichen
        foreach (['', 'A', str_repeat('X', 81), "Wien\nInjection"] as $invalidName) {
            try {
                $locationService->create($admin, $invalidName, '198.51.100.1', $t0);
                self::fail(sprintf('Ungültiger Standortname "%s" hätte abgelehnt werden müssen.', $invalidName));
            } catch (LocationValidationException) {
                // Erwartet
            }
        }

        // 2. Zwei Standorte anlegen -> eindeutige 128-Bit-Base64Url-Ping-Keys (22 Zeichen)
        $loc1 = $locationService->create($admin, '  Wien RZ1  ', '198.51.100.1', $t0);
        $loc2 = $locationService->create($admin, 'Graz Büro', '198.51.100.1', $t0->modify('+1 second'));

        $loc1Id = $loc1->getId();
        $loc2Id = $loc2->getId();
        self::assertNotNull($loc1Id);
        self::assertNotNull($loc2Id);
        self::assertSame('Wien RZ1', $loc1->getName());
        self::assertMatchesRegularExpression('/^[A-Za-z0-9_-]{22}$/', $loc1->getPingKey());
        self::assertMatchesRegularExpression('/^[A-Za-z0-9_-]{22}$/', $loc2->getPingKey());
        self::assertNotSame($loc1->getPingKey(), $loc2->getPingKey());

        // Case-insensitiver Dubletten-Schutz
        try {
            $locationService->create($admin, 'wien rz1', '198.51.100.1', $t0);
            self::fail('Doppelter Standortname hätte abgelehnt werden müssen.');
        } catch (LocationValidationException) {
            // Erwartet
        }

        // 3. Umbenennung prüfen (Konflikt mit anderem Standort abgelehnt, eigene Umbenennung ok)
        try {
            $locationService->update($admin, $loc1Id, 'GRAZ BÜRO', '198.51.100.1', $t0->modify('+5 seconds'));
            self::fail('Umbenennung auf bestehenden Namen hätte abgelehnt werden müssen.');
        } catch (LocationValidationException) {
            // Erwartet
        }

        $updated = $locationService->update($admin, $loc1Id, 'Wien Rechenzentrum 1', '198.51.100.1', $t0->modify('+10 seconds'));
        self::assertSame('Wien Rechenzentrum 1', $updated->getName());

        // 4. Ping-Key-Rotation: alter Key wird sofort ungültig, neuer Key funktioniert, kein Key im Audit-Log (ASVS V11.5.1 / V16.2.5)
        $oldKey = $loc1->getPingKey();
        self::assertNotNull($locationService->findByPingKey($oldKey));

        $rotated = $locationService->rotatePingKey($admin, $loc1Id, '198.51.100.1', $t0->modify('+20 seconds'));
        $newKey = $rotated->getPingKey();

        self::assertMatchesRegularExpression('/^[A-Za-z0-9_-]{22}$/', $newKey);
        self::assertNotSame($oldKey, $newKey);
        self::assertNull($locationService->findByPingKey($oldKey));

        $foundByNewKey = $locationService->findByPingKey($newKey);
        self::assertNotNull($foundByNewKey);
        self::assertSame($loc1Id, $foundByNewKey->getId());

        // Prüfen, dass weder der alte noch der neue Ping-Key jemals in audit_logs auftaucht
        $auditRows = $connection->fetchFirstColumn("SELECT details_json FROM audit_logs WHERE event_type = 'location.ping_key.rotated'");
        self::assertCount(1, $auditRows);
        $detailsStr = is_string($auditRows[0]) ? $auditRows[0] : '';
        self::assertStringNotContainsString($oldKey, $detailsStr);
        self::assertStringNotContainsString($newKey, $detailsStr);

        // 5. Löschen & 404 bei erneutem Zugriff
        $locationService->delete($admin, $loc2Id, '198.51.100.1', $t0->modify('+30 seconds'));
        self::assertCount(1, $locationService->listForUser($admin));

        try {
            $locationService->getForUser($admin, $loc2Id, '198.51.100.1');
            self::fail('Gelöschter Standort hätte LocationNotFoundException auslösen müssen.');
        } catch (LocationNotFoundException) {
            // Erwartet
        }
    }

    public function testLocationPauseMaintenanceModeIndefiniteAndTimed(): void
    {
        $config = TestDatabaseFactory::createTestConfig(singleHostMode: false, requireHttps: true);
        $app = ApplicationFactory::create($config);
        $container = $app->getContainer();

        /** @var EntityManagerInterface $em */
        $em = $container->get(EntityManagerInterface::class);
        MigrationRunnerFactory::migrate($em, $config->rootPath . '/migrations', 'latest');

        /** @var PasswordService $passwordService */
        $passwordService = $container->get(PasswordService::class);
        /** @var LocationService $locationService */
        $locationService = $container->get(LocationService::class);

        $t0 = new DateTimeImmutable('2026-12-08 10:00:00', new DateTimeZone('UTC'));
        $admin = new User('admin', 'admin@example.test', $passwordService->hash('AdminSecurePass#2026'), UserRole::Admin, $t0);
        $admin->setMustSetupMfa(false, $t0);
        $em->persist($admin);
        $em->flush();

        $loc = $locationService->create($admin, 'Linz Filiale', '198.51.100.1', $t0);
        $locId = $loc->getId();
        self::assertNotNull($locId);
        self::assertFalse($locationService->isEffectivelyPaused($loc, $t0));

        // 1. Ablaufzeitpunkt in der Vergangenheit wird abgelehnt (ASVS V2.2.2)
        try {
            $locationService->setPause($admin, $locId, true, $t0->modify('-1 minute'), '198.51.100.1', $t0);
            self::fail('Vergangener paused_until-Zeitpunkt hätte abgelehnt werden müssen.');
        } catch (LocationValidationException) {
            // Erwartet
        }

        // 2. Unbegrenzte Wartungspause
        $locationService->setPause($admin, $locId, true, null, '198.51.100.1', $t0);
        self::assertTrue($loc->isPaused());
        self::assertNull($loc->getPausedUntil());
        self::assertTrue($locationService->isEffectivelyPaused($loc, $t0->modify('+30 days')));

        // 3. Zeitlich begrenzte Pause (+2 Stunden)
        $until = $t0->modify('+2 hours');
        $locationService->setPause($admin, $locId, true, $until, '198.51.100.1', $t0);
        self::assertTrue($loc->isPaused());
        self::assertNotNull($loc->getPausedUntil());
        self::assertTrue($locationService->isEffectivelyPaused($loc, $t0->modify('+1 hour')));
        self::assertFalse($locationService->isEffectivelyPaused($loc, $t0->modify('+2 hours')));
        self::assertFalse($locationService->isEffectivelyPaused($loc, $t0->modify('+3 hours')));

        // 4. Pause beenden löscht auch `paused_until`
        $locationService->setPause($admin, $locId, false, $until, '198.51.100.1', $t0->modify('+10 minutes'));
        self::assertFalse($loc->isPaused());
        self::assertNull($loc->getPausedUntil());
        self::assertFalse($locationService->isEffectivelyPaused($loc, $t0->modify('+10 minutes')));
    }

    public function testHttpEndpointsRbacIdorBoplaAndMassAssignmentProtection(): void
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

        $now = new DateTimeImmutable('now', new DateTimeZone('UTC'));
        $admin = new User('admin', 'admin@example.test', $passwordService->hash('AdminSecurePass#2026'), UserRole::Admin, $now);
        $admin->setMustSetupMfa(false, $now);
        $viewer = new User('viewer', 'viewer@example.test', $passwordService->hash('ViewerSecurePass#2026'), UserRole::Viewer, $now);
        $viewer->setMustSetupMfa(false, $now);
        $em->persist($admin);
        $em->persist($viewer);
        $em->flush();

        $adminSession = $sessionService->createSession($admin, '127.0.0.1', 'Admin Browser', true, $now);
        $viewerSession = $sessionService->createSession($viewer, '198.51.100.20', 'Viewer Browser', true, $now);
        $factory = new ServerRequestFactory();

        // 1. Admin legt Standort 1 per HTTP an (Mass-Assignment-Versuch mit `ping_key` & `is_paused` wird ignoriert!)
        $createReq = $factory->createServerRequest('POST', 'https://ops.example.test/locations', ['HTTPS' => 'on', 'REMOTE_ADDR' => '127.0.0.1'])
            ->withHeader('Host', 'ops.example.test')
            ->withHeader('Accept', 'application/json')
            ->withHeader('Origin', 'https://ops.example.test')
            ->withHeader('X-CSRF-Token', $adminSession->session->getCsrfToken())
            ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $adminSession->rawSessionToken])
            ->withParsedBody([
                'name' => 'Salzburg Standort',
                'ping_key' => 'attacker_injected_ping_key_1234',
                'is_paused' => true,
            ]);
        $createRes = $app->handle($createReq);
        self::assertSame(201, $createRes->getStatusCode());
        /** @var mixed $createdPayload */
        $createdPayload = json_decode((string) $createRes->getBody(), true);
        self::assertIsArray($createdPayload);
        self::assertIsArray($createdPayload['location']);
        self::assertSame('Salzburg Standort', $createdPayload['location']['name']);
        self::assertFalse($createdPayload['location']['is_paused']);
        self::assertIsString($createdPayload['location']['ping_key']);
        self::assertNotSame('attacker_injected_ping_key_1234', $createdPayload['location']['ping_key']);
        self::assertMatchesRegularExpression('/^[A-Za-z0-9_-]{22}$/', $createdPayload['location']['ping_key']);

        /** @var int $loc1Id */
        $loc1Id = $createdPayload['location']['id'];
        $loc1PingKey = $createdPayload['location']['ping_key'];

        // Standort 2 direkt anlegen; Viewer erhält NUR Zugriff auf Standort 1
        $loc2 = $locationService->create($admin, 'Innsbruck Standort', '127.0.0.1', $now);
        $loc2Id = $loc2->getId();
        self::assertNotNull($loc2Id);

        $managedLoc1 = $locationService->getForUser($admin, $loc1Id, '127.0.0.1');
        $viewer->assignLocation($managedLoc1);
        $em->flush();

        // 2. Viewer ruft GET /locations auf -> sieht NUR Standort 1 und NIEMALS `ping_key` (BOPLA / IDOR)
        $viewerListReq = $factory->createServerRequest('GET', 'https://ops.example.test/locations', ['HTTPS' => 'on', 'REMOTE_ADDR' => '198.51.100.20'])
            ->withHeader('Host', 'ops.example.test')
            ->withHeader('Accept', 'application/json')
            ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $viewerSession->rawSessionToken]);
        $viewerListRes = $app->handle($viewerListReq);
        self::assertSame(200, $viewerListRes->getStatusCode());
        $viewerListBody = (string) $viewerListRes->getBody();
        self::assertStringNotContainsString('ping_key', $viewerListBody);
        self::assertStringNotContainsString($loc1PingKey, $viewerListBody);
        self::assertStringContainsString('Salzburg Standort', $viewerListBody);
        self::assertStringNotContainsString('Innsbruck Standort', $viewerListBody);

        // 3. Viewer ruft GET /locations/{loc1Id} auf -> 200 ohne `ping_key`
        $viewerGetOwnReq = $factory->createServerRequest('GET', 'https://ops.example.test/locations/' . $loc1Id, ['HTTPS' => 'on', 'REMOTE_ADDR' => '198.51.100.20'])
            ->withHeader('Host', 'ops.example.test')
            ->withHeader('Accept', 'application/json')
            ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $viewerSession->rawSessionToken]);
        $viewerGetOwnRes = $app->handle($viewerGetOwnReq);
        self::assertSame(200, $viewerGetOwnRes->getStatusCode());
        self::assertStringNotContainsString('ping_key', (string) $viewerGetOwnRes->getBody());

        // 4. Viewer ruft fremden & nicht-existenten Standort auf -> beides 403 (keine Existenz-Enumeration, ASVS V8.2.2)
        foreach ([$loc2Id, 99999] as $forbiddenId) {
            $req = $factory->createServerRequest('GET', 'https://ops.example.test/locations/' . $forbiddenId, ['HTTPS' => 'on', 'REMOTE_ADDR' => '198.51.100.20'])
                ->withHeader('Host', 'ops.example.test')
                ->withHeader('Accept', 'application/json')
                ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $viewerSession->rawSessionToken]);
            self::assertSame(403, $app->handle($req)->getStatusCode());
        }

        // Admin erhält bei nicht-existentem Standort 404
        $adminMissingReq = $factory->createServerRequest('GET', 'https://ops.example.test/locations/99999', ['HTTPS' => 'on', 'REMOTE_ADDR' => '127.0.0.1'])
            ->withHeader('Host', 'ops.example.test')
            ->withHeader('Accept', 'application/json')
            ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $adminSession->rawSessionToken]);
        self::assertSame(404, $app->handle($adminMissingReq)->getStatusCode());

        // 5. Viewer darf keine Schreibaktionen ausführen (HTTP 403 + Service AuthorizationException)
        $viewerWriteReq = $factory->createServerRequest('POST', 'https://ops.example.test/locations/' . $loc1Id . '/rotate-key', ['HTTPS' => 'on', 'REMOTE_ADDR' => '198.51.100.20'])
            ->withHeader('Host', 'ops.example.test')
            ->withHeader('Accept', 'application/json')
            ->withHeader('Origin', 'https://ops.example.test')
            ->withHeader('X-CSRF-Token', $viewerSession->session->getCsrfToken())
            ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $viewerSession->rawSessionToken]);
        self::assertSame(403, $app->handle($viewerWriteReq)->getStatusCode());

        try {
            $locationService->create($viewer, 'Verboten', '198.51.100.20', $now);
            self::fail('Viewer hätte keinen Standort anlegen dürfen.');
        } catch (AuthorizationException) {
            // Erwartet
        }

        // 6. Admin rotiert Key, setzt zeitlich begrenzte Pause (und prüft 422 bei kaputtem Datum) und löscht Standort 2
        $rotateReq = $factory->createServerRequest('POST', 'https://ops.example.test/locations/' . $loc1Id . '/rotate-key', ['HTTPS' => 'on', 'REMOTE_ADDR' => '127.0.0.1'])
            ->withHeader('Host', 'ops.example.test')
            ->withHeader('Accept', 'application/json')
            ->withHeader('Origin', 'https://ops.example.test')
            ->withHeader('X-CSRF-Token', $adminSession->session->getCsrfToken())
            ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $adminSession->rawSessionToken]);
        $rotateRes = $app->handle($rotateReq);
        self::assertSame(200, $rotateRes->getStatusCode());
        /** @var mixed $rotateJson */
        $rotateJson = json_decode((string) $rotateRes->getBody(), true);
        self::assertIsArray($rotateJson);
        self::assertSame('ping_key_rotated', $rotateJson['status']);
        self::assertIsArray($rotateJson['location']);
        self::assertNotSame($loc1PingKey, $rotateJson['location']['ping_key']);

        $badPauseReq = $factory->createServerRequest('POST', 'https://ops.example.test/locations/' . $loc1Id . '/pause', ['HTTPS' => 'on', 'REMOTE_ADDR' => '127.0.0.1'])
            ->withHeader('Host', 'ops.example.test')
            ->withHeader('Accept', 'application/json')
            ->withHeader('Origin', 'https://ops.example.test')
            ->withHeader('X-CSRF-Token', $adminSession->session->getCsrfToken())
            ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $adminSession->rawSessionToken])
            ->withParsedBody(['is_paused' => '1', 'paused_until' => 'not-a-date']);
        self::assertSame(422, $app->handle($badPauseReq)->getStatusCode());

        $futureIso = $now->modify('+4 hours')->format('Y-m-d\TH:i:s\Z');
        $goodPauseReq = $factory->createServerRequest('POST', 'https://ops.example.test/locations/' . $loc1Id . '/pause', ['HTTPS' => 'on', 'REMOTE_ADDR' => '127.0.0.1'])
            ->withHeader('Host', 'ops.example.test')
            ->withHeader('Accept', 'application/json')
            ->withHeader('Origin', 'https://ops.example.test')
            ->withHeader('X-CSRF-Token', $adminSession->session->getCsrfToken())
            ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $adminSession->rawSessionToken])
            ->withParsedBody(['is_paused' => '1', 'paused_until' => $futureIso]);
        $goodPauseRes = $app->handle($goodPauseReq);
        self::assertSame(200, $goodPauseRes->getStatusCode());
        /** @var mixed $pauseJson */
        $pauseJson = json_decode((string) $goodPauseRes->getBody(), true);
        self::assertIsArray($pauseJson);
        self::assertSame('paused', $pauseJson['status']);
        self::assertIsArray($pauseJson['location']);
        self::assertTrue($pauseJson['location']['is_effectively_paused']);

        $deleteReq = $factory->createServerRequest('POST', 'https://ops.example.test/locations/' . $loc2Id . '/delete', ['HTTPS' => 'on', 'REMOTE_ADDR' => '127.0.0.1'])
            ->withHeader('Host', 'ops.example.test')
            ->withHeader('Accept', 'application/json')
            ->withHeader('Origin', 'https://ops.example.test')
            ->withHeader('X-CSRF-Token', $adminSession->session->getCsrfToken())
            ->withCookieParams([CookieHelper::PROD_SESSION_COOKIE => $adminSession->rawSessionToken]);
        $deleteRes = $app->handle($deleteReq);
        self::assertSame(200, $deleteRes->getStatusCode());
        self::assertCount(1, $locationService->listForUser($admin));
    }
}
