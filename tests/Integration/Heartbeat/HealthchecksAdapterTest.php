<?php

declare(strict_types=1);

namespace App\Tests\Integration\Heartbeat;

use App\Application\Service\Device\DeviceInput;
use App\Application\Service\Device\DeviceService;
use App\Application\Service\Location\LocationService;
use App\Application\Service\SettingsService;
use App\Bootstrap\ApplicationFactory;
use App\Domain\Entity\Device;
use App\Domain\Entity\Location;
use App\Domain\Entity\User;
use App\Domain\Enum\DeviceStatus;
use App\Domain\Enum\UserRole;
use App\Infrastructure\Crypto\PasswordService;
use App\Infrastructure\Persistence\MigrationRunnerFactory;
use App\Tests\Support\TestDatabaseFactory;
use DateTimeImmutable;
use DateTimeZone;
use Doctrine\DBAL\Connection;
use Doctrine\ORM\EntityManagerInterface;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseInterface;
use Slim\App;
use Slim\Psr7\Factory\ServerRequestFactory;
use Slim\Psr7\Factory\StreamFactory;

/**
 * HTTP-Integrationstests für T4.2: Adapter 1 – Healthchecks.io (`/ping/*`).
 *
 * Verifiziert OWASP ASVS 5.0.0 V1.1.1, V2.2.1, V4.1.1, V4.1.2, V13.4.5 und V14.2.1:
 * - Alle Routen: `/ping/{uuid}` & `/ping/{ping_key}/{slug}` inkl. `/start`, `/fail`, `/log`, `/{exit_code}`
 * - GET, POST und HEAD (strikt ohne Body bei HEAD)
 * - Exit-Codes `0=UP`, `1..255=FAIL`, ungültige Exit-Codes = `400`
 * - `rid`-Laufzeitberechnung (`start → success`) in Millisekunden
 * - Optionaler `Authorization: Bearer`-Header (UUID, `ping_token` & Standort-`ping_key` + Slug)
 * - Filter-Regeln (`only_post` & Keywords), Rate-Limit (`429`), deaktivierter Adapter (`404`),
 *   falsche Tokens (`404` ohne Info-Leak) sowie Host-/HTTPS-Isolation (`404` auf UI-Host, `426` bei HTTP)
 */
final class HealthchecksAdapterTest extends TestCase
{
    public function testUuidAndSlugRoutesHeadExitCodesRidDurationAndBearerAuth(): void
    {
        [$app, $em, $connection, $location, $device] = $this->bootstrap();

        $uuid = $device->getPingUuid();
        $pingToken = $device->getPingToken();
        $pingKey = $location->getPingKey();
        $slug = $device->getSlug();
        $deviceId = $device->getId();
        self::assertNotNull($deviceId);

        // 1. GET /ping/{uuid} -> 200 OK, text/plain; charset=UTF-8, kein Set-Cookie, Status UP
        $resGet = $this->sendPing($app, 'GET', '/ping/' . $uuid);
        self::assertSame(200, $resGet->getStatusCode());
        self::assertSame('text/plain; charset=UTF-8', $resGet->getHeaderLine('Content-Type'));
        self::assertSame('OK', (string) $resGet->getBody());
        self::assertSame('', $resGet->getHeaderLine('Set-Cookie'));
        self::assertSame(DeviceStatus::Up, $this->reloadDevice($em, $deviceId)->getStatus());

        // 2. HEAD /ping/{uuid} -> 200 OK, strikt leerer Body
        $resHead = $this->sendPing($app, 'HEAD', '/ping/' . $uuid);
        self::assertSame(200, $resHead->getStatusCode());
        self::assertSame('', (string) $resHead->getBody());
        self::assertSame('', $resHead->getHeaderLine('Set-Cookie'));

        // 3. POST /ping/{uuid}/fail mit Log-Body -> 200 OK, Status DOWN, Body gespeichert
        $resFail = $this->sendPing($app, 'POST', '/ping/' . $uuid . '/fail', 'Backup exit 1: disk full');
        self::assertSame(200, $resFail->getStatusCode());
        self::assertSame(DeviceStatus::Down, $this->reloadDevice($em, $deviceId)->getStatus());
        self::assertSame('Backup exit 1: disk full', $connection->fetchOne('SELECT body_excerpt FROM pings ORDER BY id DESC LIMIT 1'));

        // 4. POST /ping/{uuid}/log -> 200 OK, Status bleibt DOWN (Log-Only), Signal = log
        $resLog = $this->sendPing($app, 'POST', '/ping/' . $uuid . '/log', 'Still investigating');
        self::assertSame(200, $resLog->getStatusCode());
        self::assertSame(DeviceStatus::Down, $this->reloadDevice($em, $deviceId)->getStatus());
        self::assertSame('log', $connection->fetchOne('SELECT signal_type FROM pings ORDER BY id DESC LIMIT 1'));

        // 5. Exit-Codes: 0 = UP, 1 = FAIL, 255 = FAIL, 256 / invalid = 400
        self::assertSame(200, $this->sendPing($app, 'GET', '/ping/' . $uuid . '/0')->getStatusCode());
        self::assertSame(DeviceStatus::Up, $this->reloadDevice($em, $deviceId)->getStatus());
        self::assertSame(0, (int) $connection->fetchOne('SELECT exit_code FROM pings ORDER BY id DESC LIMIT 1'));

        self::assertSame(200, $this->sendPing($app, 'GET', '/ping/' . $uuid . '/1')->getStatusCode());
        self::assertSame(DeviceStatus::Down, $this->reloadDevice($em, $deviceId)->getStatus());
        self::assertSame(1, (int) $connection->fetchOne('SELECT exit_code FROM pings ORDER BY id DESC LIMIT 1'));

        self::assertSame(200, $this->sendPing($app, 'GET', '/ping/' . $uuid . '/255')->getStatusCode());
        self::assertSame(DeviceStatus::Down, $this->reloadDevice($em, $deviceId)->getStatus());
        self::assertSame(255, (int) $connection->fetchOne('SELECT exit_code FROM pings ORDER BY id DESC LIMIT 1'));

        self::assertSame(400, $this->sendPing($app, 'GET', '/ping/' . $uuid . '/256')->getStatusCode());
        self::assertSame(400, $this->sendPing($app, 'GET', '/ping/' . $uuid . '/unknown')->getStatusCode());

        // 6. Standort-Ping-Key + Slug Routen (/ping/{ping_key}/{slug} + /start + /42 + /0)
        self::assertSame(200, $this->sendPing($app, 'GET', '/ping/' . $pingKey . '/' . $slug)->getStatusCode());
        self::assertSame(DeviceStatus::Up, $this->reloadDevice($em, $deviceId)->getStatus());

        self::assertSame(200, $this->sendPing($app, 'GET', '/ping/' . $pingKey . '/' . $slug . '/42')->getStatusCode());
        self::assertSame(DeviceStatus::Down, $this->reloadDevice($em, $deviceId)->getStatus());
        self::assertSame(42, (int) $connection->fetchOne('SELECT exit_code FROM pings ORDER BY id DESC LIMIT 1'));

        self::assertSame(200, $this->sendPing($app, 'GET', '/ping/' . $pingKey . '/' . $slug . '/0')->getStatusCode());
        self::assertSame(DeviceStatus::Up, $this->reloadDevice($em, $deviceId)->getStatus());

        // 7. `rid`-Laufzeitberechnung (`start → success` in Millisekunden)
        $rid = '550e8400-e29b-41d4-a716-446655440099';
        $resStart = $this->sendPing($app, 'POST', '/ping/' . $pingKey . '/' . $slug . '/start?rid=' . $rid);
        self::assertSame(200, $resStart->getStatusCode());
        self::assertSame(DeviceStatus::Started, $this->reloadDevice($em, $deviceId)->getStatus());

        // Start-Zeitstempel deterministisch 5 Sekunden in die Vergangenheit setzen für reproduzierbare ms-Messung
        $pastStart = (new DateTimeImmutable('now', new DateTimeZone('UTC')))->modify('-5 seconds')->format('Y-m-d H:i:s');
        $connection->executeStatement(
            "UPDATE pings SET received_at = :ts WHERE run_id = :rid AND signal_type = 'start'",
            ['ts' => $pastStart, 'rid' => $rid],
        );
        $em->clear();

        $resFinish = $this->sendPing($app, 'POST', '/ping/' . $pingKey . '/' . $slug . '?rid=' . $rid, 'finished');
        self::assertSame(200, $resFinish->getStatusCode());
        self::assertSame(DeviceStatus::Up, $this->reloadDevice($em, $deviceId)->getStatus());
        $durationMs = (int) $connection->fetchOne(
            "SELECT duration_ms FROM pings WHERE run_id = :rid AND signal_type = 'success' ORDER BY id DESC LIMIT 1",
            ['rid' => $rid],
        );
        self::assertGreaterThanOrEqual(4000, $durationMs);
        self::assertLessThan(15000, $durationMs);

        // Ungültige `rid` -> 400 Bad Request
        self::assertSame(400, $this->sendPing($app, 'GET', '/ping/' . $uuid . '?rid=<script>')->getStatusCode());

        // 8. Optionaler `Authorization: Bearer`-Header (ASVS V14.2.1 Alternative ohne Secret in der URL)
        self::assertSame(200, $this->sendPing($app, 'POST', '/ping/fail', 'via bearer token', ['Authorization' => 'Bearer ' . $pingToken])->getStatusCode());
        self::assertSame(DeviceStatus::Down, $this->reloadDevice($em, $deviceId)->getStatus());

        self::assertSame(200, $this->sendPing($app, 'POST', '/ping', 'via bearer uuid', ['Authorization' => 'Bearer ' . $uuid])->getStatusCode());
        self::assertSame(DeviceStatus::Up, $this->reloadDevice($em, $deviceId)->getStatus());

        self::assertSame(200, $this->sendPing($app, 'POST', '/ping/' . $slug . '/fail', null, ['Authorization' => 'Bearer ' . $pingKey])->getStatusCode());
        self::assertSame(DeviceStatus::Down, $this->reloadDevice($em, $deviceId)->getStatus());

        self::assertSame(200, $this->sendPing($app, 'POST', '/ping/' . $slug, null, ['Authorization' => 'Bearer ' . $pingKey])->getStatusCode());
        self::assertSame(DeviceStatus::Up, $this->reloadDevice($em, $deviceId)->getStatus());
    }

    public function testFilterRulesUnknownTokensDisabledToggleRateLimitAndHostIsolation(): void
    {
        [$app, $em, $connection, $location, $device, $settings] = $this->bootstrap();

        $uuid = $device->getPingUuid();
        $pingKey = $location->getPingKey();
        $deviceId = $device->getId();
        self::assertNotNull($deviceId);

        // 1. Filter-Regeln aktivieren (`only_post` + Keywords Fail/Success)
        $device->setFilterRulesJson('{"only_post":true,"body_keywords_fail":["FATAL"],"body_keywords_success":["DONE"]}');
        $em->flush();

        // GET wird durch `only_post` als `ignored` gespeichert (HTTP 200 analog healthchecks.io, kein Statuswechsel)
        $resIgnored = $this->sendPing($app, 'GET', '/ping/' . $uuid);
        self::assertSame(200, $resIgnored->getStatusCode());
        self::assertSame('ignored', $connection->fetchOne('SELECT signal_type FROM pings ORDER BY id DESC LIMIT 1'));
        self::assertSame(DeviceStatus::New, $this->reloadDevice($em, $deviceId)->getStatus());

        // POST mit Fail-Keyword -> Status DOWN
        self::assertSame(200, $this->sendPing($app, 'POST', '/ping/' . $uuid, 'Backup FATAL error')->getStatusCode());
        self::assertSame(DeviceStatus::Down, $this->reloadDevice($em, $deviceId)->getStatus());

        // POST mit Success-Keyword -> Status UP
        self::assertSame(200, $this->sendPing($app, 'POST', '/ping/' . $uuid, 'Backup DONE')->getStatusCode());
        self::assertSame(DeviceStatus::Up, $this->reloadDevice($em, $deviceId)->getStatus());

        // 2. Falsche/unbekannte Tokens liefern identisches generisches 404 ohne Info-Leak
        $unknownCases = [
            '/ping',
            '/ping/00000000-0000-4000-8000-000000000000',
            '/ping/invalid-token-format',
            '/ping/' . $pingKey . '/non-existent-slug',
            '/ping/wrong_ping_key_1234567890/' . $device->getSlug(),
        ];
        foreach ($unknownCases as $path) {
            $res = $this->sendPing($app, 'GET', $path);
            self::assertSame(404, $res->getStatusCode(), 'Pfad ' . $path . ' muss 404 liefern.');
            self::assertSame('Not Found', (string) $res->getBody());
        }

        // 3. Deaktivierter Endpunkt in `app_settings` -> 404 (und leerer Body bei HEAD)
        $settings->set(SettingsService::KEY_ENDPOINT_HEALTHCHECKS, '0');
        $resDisabled = $this->sendPing($app, 'POST', '/ping/' . $uuid, 'Backup DONE');
        self::assertSame(404, $resDisabled->getStatusCode());

        $resDisabledHead = $this->sendPing($app, 'HEAD', '/ping/' . $uuid);
        self::assertSame(404, $resDisabledHead->getStatusCode());
        self::assertSame('', (string) $resDisabledHead->getBody());

        $settings->set(SettingsService::KEY_ENDPOINT_HEALTHCHECKS, '1');

        // 4. Host- & HTTPS-Isolation (ADR-03 / ASVS V3.5.4 / V4.1.2)
        $factory = new ServerRequestFactory();

        // Ping-Route auf UI-Host -> 404
        $uiHostReq = $factory->createServerRequest('GET', 'https://ops.example.test/ping/' . $uuid, ['HTTPS' => 'on', 'REMOTE_ADDR' => '198.51.100.5'])
            ->withHeader('Host', 'ops.example.test');
        self::assertSame(404, $app->handle($uiHostReq)->getStatusCode());

        // Plain-HTTP auf Ping-Host -> 426 Upgrade Required (niemals Redirect!)
        $plainHttpReq = $factory->createServerRequest('GET', 'http://hb.example.test/ping/' . $uuid, ['REMOTE_ADDR' => '198.51.100.5'])
            ->withHeader('Host', 'hb.example.test');
        $plainHttpRes = $app->handle($plainHttpReq);
        self::assertSame(426, $plainHttpRes->getStatusCode());
        self::assertSame('', $plainHttpRes->getHeaderLine('Location'));

        // 5. Rate-Limit -> HTTP 429 mit Retry-After
        $settings->set(SettingsService::KEY_SECURITY_PING_RATE_LIMIT, '4');
        // Bereits 3 Pings im Fenster gesendet -> 4. ok, 5. -> 429
        self::assertSame(200, $this->sendPing($app, 'POST', '/ping/' . $uuid, 'Backup DONE')->getStatusCode());
        $rateLimitedRes = $this->sendPing($app, 'POST', '/ping/' . $uuid, 'Backup DONE');
        self::assertSame(429, $rateLimitedRes->getStatusCode());
        self::assertNotSame('', $rateLimitedRes->getHeaderLine('Retry-After'));
    }

    /**
     * @param App<\Psr\Container\ContainerInterface> $app
     * @param array<string, string> $headers
     */
    private function sendPing(
        App $app,
        string $method,
        string $pathAndQuery,
        ?string $body = null,
        array $headers = [],
    ): ResponseInterface {
        $factory = new ServerRequestFactory();
        $request = $factory->createServerRequest(
            $method,
            'https://hb.example.test' . $pathAndQuery,
            ['HTTPS' => 'on', 'REMOTE_ADDR' => '198.51.100.50'],
        )
            ->withHeader('Host', 'hb.example.test')
            ->withHeader('User-Agent', 'curl/8.5.0');

        foreach ($headers as $name => $value) {
            $request = $request->withHeader($name, $value);
        }

        if ($body !== null) {
            $streamFactory = new StreamFactory();
            $request = $request->withBody($streamFactory->createStream($body));
        }

        return $app->handle($request);
    }

    private function reloadDevice(EntityManagerInterface $em, int $deviceId): Device
    {
        $em->clear();
        $device = $em->find(Device::class, $deviceId);
        self::assertInstanceOf(Device::class, $device);

        return $device;
    }

    /**
     * @return array{0: App<\Psr\Container\ContainerInterface>, 1: EntityManagerInterface, 2: Connection, 3: Location, 4: Device, 5: SettingsService}
     */
    private function bootstrap(): array
    {
        $config = TestDatabaseFactory::createTestConfig(singleHostMode: false, requireHttps: true);
        $app = ApplicationFactory::create($config);
        $container = $app->getContainer();

        /** @var EntityManagerInterface $em */
        $em = $container->get(EntityManagerInterface::class);
        MigrationRunnerFactory::migrate($em, $config->rootPath . '/migrations', 'latest');

        /** @var Connection $connection */
        $connection = $container->get(Connection::class);
        /** @var SettingsService $settings */
        $settings = $container->get(SettingsService::class);
        $settings->seedDefaults();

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

        $location = $locationService->create($admin, 'Wien', '127.0.0.1', $t0);
        $locId = $location->getId();
        self::assertNotNull($locId);

        $device = $deviceService->create($admin, new DeviceInput($locId, 'Proxmox Backup'), '127.0.0.1', $t0);

        return [$app, $em, $connection, $location, $device, $settings];
    }
}
