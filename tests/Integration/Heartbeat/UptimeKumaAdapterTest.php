<?php

declare(strict_types=1);

namespace App\Tests\Integration\Heartbeat;

use App\Application\Service\Device\DeviceInput;
use App\Application\Service\Device\DeviceService;
use App\Application\Service\Location\LocationService;
use App\Application\Service\Metric\MetricRuleInput;
use App\Application\Service\Metric\MetricRuleService;
use App\Application\Service\SettingsService;
use App\Bootstrap\ApplicationFactory;
use App\Domain\Entity\Device;
use App\Domain\Entity\User;
use App\Domain\Enum\AlertSeverity;
use App\Domain\Enum\DeviceStatus;
use App\Domain\Enum\MetricOperator;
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
 * HTTP-Integrationstests für T4.3: Adapter 2 – Uptime Kuma Push (`/api/push/{token}`).
 *
 * Verifiziert OWASP ASVS 5.0.0 V1.1.1, V2.2.1 und V4.1.1:
 * - `status=up` & `status=down` über GET & POST (+ optional `Authorization: Bearer`)
 * - JSON-Antwort exakt `{"ok":true}` mit `Content-Type: application/json; charset=UTF-8`
 * - Speicherung der `ping`-Latenz als Metrik `ping_ms` (inkl. Schwellwert-Regel-Auswertung)
 * - Saubere Akzeptanz leerer `ping=`-Parameter (Uptime-Kuma-Standard-URL)
 * - Validierungsfehler (`400`), unbekannte Tokens (`404`), deaktivierter Adapter (`404`) & Rate-Limit (`429`)
 */
final class UptimeKumaAdapterTest extends TestCase
{
    public function testUpDownPingMsMetricThresholdRulePostAndBearerAuth(): void
    {
        [$app, $em, $connection, $device, $admin] = $this->bootstrap();

        $token = $device->getPingToken();
        $deviceId = $device->getId();
        self::assertNotNull($deviceId);

        /** @var MetricRuleService $metricRuleService */
        $metricRuleService = $app->getContainer()->get(MetricRuleService::class);
        $metricRuleService->create($admin, $deviceId, new MetricRuleInput(
            metricKey: 'ping_ms',
            operator: MetricOperator::GreaterThan,
            thresholdValue: '500',
            severity: AlertSeverity::Warning,
        ), '127.0.0.1');

        // 1. GET status=up mit ping=42.5 -> 200 {"ok":true}, Status UP, Metrik ping_ms = 42.5 ms gespeichert
        $resUp = $this->sendPush($app, 'GET', '/api/push/' . $token . '?status=up&msg=OK&ping=42.5');
        self::assertSame(200, $resUp->getStatusCode());
        self::assertSame('application/json; charset=UTF-8', $resUp->getHeaderLine('Content-Type'));
        self::assertSame('{"ok":true}', (string) $resUp->getBody());
        self::assertSame('', $resUp->getHeaderLine('Set-Cookie'));

        $reloaded = $this->reloadDevice($em, $deviceId);
        self::assertSame(DeviceStatus::Up, $reloaded->getStatus());
        self::assertStringContainsString('"ping_ms"', (string) $reloaded->getLastMetricsJson());

        $metricRow = $connection->fetchAssociative(
            "SELECT metric_key, value_numeric, unit FROM device_metrics WHERE device_id = :id ORDER BY id DESC LIMIT 1",
            ['id' => $deviceId],
        );
        self::assertIsArray($metricRow);
        self::assertSame('ping_ms', $metricRow['metric_key']);
        self::assertEqualsWithDelta(42.5, (float) $metricRow['value_numeric'], 0.0001);
        self::assertSame('ms', $metricRow['unit']);

        $pingRow = $connection->fetchAssociative(
            'SELECT adapter, signal_type, duration_ms, body_excerpt FROM pings WHERE device_id = :id ORDER BY id DESC LIMIT 1',
            ['id' => $deviceId],
        );
        self::assertIsArray($pingRow);
        self::assertSame('uptime_kuma', $pingRow['adapter']);
        self::assertSame('success', $pingRow['signal_type']);
        self::assertSame(43, (int) $pingRow['duration_ms']);
        self::assertSame('OK', $pingRow['body_excerpt']);

        // 2. Standard-Uptime-Kuma-URL mit leerem `ping=` -> 200 {"ok":true}, keine zusätzliche Metrik-Zeile
        $countBeforeEmpty = (int) $connection->fetchOne('SELECT COUNT(*) FROM device_metrics WHERE device_id = ?', [$deviceId]);
        $resEmptyPing = $this->sendPush($app, 'GET', '/api/push/' . $token . '?status=up&msg=Healthy&ping=');
        self::assertSame(200, $resEmptyPing->getStatusCode());
        self::assertSame('{"ok":true}', (string) $resEmptyPing->getBody());
        self::assertSame($countBeforeEmpty, (int) $connection->fetchOne('SELECT COUNT(*) FROM device_metrics WHERE device_id = ?', [$deviceId]));

        // 3. Schwellwert-Regel auf `ping_ms > 500` löst WARNING aus
        $resHighPing = $this->sendPush($app, 'GET', '/api/push/' . $token . '?status=up&msg=Slow&ping=750');
        self::assertSame(200, $resHighPing->getStatusCode());
        self::assertSame(DeviceStatus::Warning, $this->reloadDevice($em, $deviceId)->getStatus());

        // 4. GET status=down -> 200 {"ok":true}, Status DOWN, signal_type = fail
        $resDown = $this->sendPush($app, 'GET', '/api/push/' . $token . '?status=down&msg=Service+stopped&ping=120');
        self::assertSame(200, $resDown->getStatusCode());
        self::assertSame('{"ok":true}', (string) $resDown->getBody());
        self::assertSame(DeviceStatus::Down, $this->reloadDevice($em, $deviceId)->getStatus());
        self::assertSame('fail', $connection->fetchOne('SELECT signal_type FROM pings ORDER BY id DESC LIMIT 1'));
        self::assertSame('Service stopped', $connection->fetchOne('SELECT body_excerpt FROM pings ORDER BY id DESC LIMIT 1'));

        // 5. POST mit JSON-Body (status=up, ping=18) -> 200 {"ok":true}, Status wieder UP
        $resPostJson = $this->sendPush(
            $app,
            'POST',
            '/api/push/' . $token,
            '{"status":"up","msg":"Recovered via POST","ping":18}',
            ['Content-Type' => 'application/json'],
        );
        self::assertSame(200, $resPostJson->getStatusCode());
        self::assertSame('{"ok":true}', (string) $resPostJson->getBody());
        self::assertSame(DeviceStatus::Up, $this->reloadDevice($em, $deviceId)->getStatus());

        // 6. Optionaler Bearer-Header ohne Token in URL (`/api/push`)
        $resBearer = $this->sendPush(
            $app,
            'POST',
            '/api/push?status=up&msg=Bearer+OK&ping=9.5',
            null,
            ['Authorization' => 'Bearer ' . $token],
        );
        self::assertSame(200, $resBearer->getStatusCode());
        self::assertSame('{"ok":true}', (string) $resBearer->getBody());
    }

    public function testValidationErrorsUnknownTokensDisabledToggleHostIsolationAndRateLimit(): void
    {
        [$app, , , $device, , $settings] = $this->bootstrap();
        $token = $device->getPingToken();

        // 1. Ungültiger status oder ping -> 400 Bad Request mit JSON
        foreach ([
            '/api/push/' . $token . '?status=broken',
            '/api/push/' . $token . '?status=up&ping=not-a-number',
            '/api/push/' . $token . '?status=up&ping=-5',
            '/api/push/' . $token . '?status=up&ping=1e4',
        ] as $invalidPath) {
            $res = $this->sendPush($app, 'GET', $invalidPath);
            self::assertSame(400, $res->getStatusCode(), 'Pfad ' . $invalidPath . ' muss 400 liefern.');
            self::assertSame('application/json; charset=UTF-8', $res->getHeaderLine('Content-Type'));
            self::assertStringContainsString('"ok":false', (string) $res->getBody());
        }

        // 2. Unbekannter/fehlender Token -> generisches 404 ohne Info-Leak
        foreach (['/api/push', '/api/push/invalid_token_123456789012'] as $unknownPath) {
            $res = $this->sendPush($app, 'GET', $unknownPath);
            self::assertSame(404, $res->getStatusCode());
            self::assertSame('application/json; charset=UTF-8', $res->getHeaderLine('Content-Type'));
        }

        // 3. Deaktivierter Endpunkt -> 404
        $settings->set(SettingsService::KEY_ENDPOINT_UPTIME_KUMA, '0');
        self::assertSame(404, $this->sendPush($app, 'GET', '/api/push/' . $token . '?status=up')->getStatusCode());
        $settings->set(SettingsService::KEY_ENDPOINT_UPTIME_KUMA, '1');

        // 4. Host- & HTTPS-Isolation (ADR-03 / ASVS V3.5.4 / V4.1.2)
        $factory = new ServerRequestFactory();
        $uiHostReq = $factory->createServerRequest('GET', 'https://ops.example.test/api/push/' . $token, ['HTTPS' => 'on'])
            ->withHeader('Host', 'ops.example.test');
        self::assertSame(404, $app->handle($uiHostReq)->getStatusCode());

        $plainHttpReq = $factory->createServerRequest('GET', 'http://hb.example.test/api/push/' . $token)
            ->withHeader('Host', 'hb.example.test');
        self::assertSame(426, $app->handle($plainHttpReq)->getStatusCode());

        // 5. Rate-Limit -> 429 mit Retry-After
        $settings->set(SettingsService::KEY_SECURITY_PING_RATE_LIMIT, '2');
        $first = $this->sendPush($app, 'GET', '/api/push/' . $token . '?status=up&msg=1');
        $second = $this->sendPush($app, 'GET', '/api/push/' . $token . '?status=up&msg=2');
        $limited = $this->sendPush($app, 'GET', '/api/push/' . $token . '?status=up&msg=3');
        self::assertSame(200, $first->getStatusCode());
        self::assertSame(200, $second->getStatusCode());
        self::assertSame(429, $limited->getStatusCode());
        self::assertNotSame('', $limited->getHeaderLine('Retry-After'));
    }

    /**
     * @param App<\Psr\Container\ContainerInterface> $app
     * @param array<string, string> $headers
     */
    private function sendPush(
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
            ['HTTPS' => 'on', 'REMOTE_ADDR' => '198.51.100.60'],
        )
            ->withHeader('Host', 'hb.example.test')
            ->withHeader('User-Agent', 'Uptime-Kuma-Push/1.0');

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
     * @return array{0: App<\Psr\Container\ContainerInterface>, 1: EntityManagerInterface, 2: Connection, 3: Device, 4: User, 5: SettingsService}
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

        $device = $deviceService->create($admin, new DeviceInput($locId, 'Home Assistant'), '127.0.0.1', $t0);

        return [$app, $em, $connection, $device, $admin, $settings];
    }
}
