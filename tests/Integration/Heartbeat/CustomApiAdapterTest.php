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
 * HTTP-Integrationstests für T4.4: Adapter 3 – Eigener Custom-JSON-Metrik-Endpunkt (`/api/v1/heartbeat`).
 *
 * Verifiziert OWASP ASVS 5.0.0 V1.1.1, V2.2.1, V2.3.2, V4.1.1 und V14.2.1:
 * - Bearer-Token-Authentifizierung (`Authorization: Bearer`) sowie Pfad-Token-Fallback
 * - Valides Metrik-JSON (strukturierte `{value, unit}`-Objekte & direkte Skalare/Bools)
 * - Automatische Schwellwert-Auswertung (`WARNING` & `DOWN`) + Recovery (`UP`)
 * - Strikte Schema-Validierung: ungültiges JSON = `400`, > 50 Metriken = `400`, unbekannte Felder = `400`
 * - Content-Type-Prüfung (`415`), Body-Limit (`413`), Auth (`401`/`404`), Toggle (`404`), Rate-Limit (`429`)
 */
final class CustomApiAdapterTest extends TestCase
{
    public function testBearerAuthValidMetricsThresholdTriggersAndPathFallback(): void
    {
        [$app, $em, $connection, $device, $admin] = $this->bootstrap();

        $token = $device->getPingToken();
        $deviceId = $device->getId();
        self::assertNotNull($deviceId);

        /** @var MetricRuleService $metricRuleService */
        $metricRuleService = $app->getContainer()->get(MetricRuleService::class);
        $metricRuleService->create($admin, $deviceId, new MetricRuleInput(
            metricKey: 'disk_percent',
            operator: MetricOperator::GreaterThan,
            thresholdValue: '80',
            severity: AlertSeverity::Warning,
        ), '127.0.0.1');
        $metricRuleService->create($admin, $deviceId, new MetricRuleInput(
            metricKey: 'disk_percent',
            operator: MetricOperator::GreaterThanOrEqual,
            thresholdValue: '95',
            severity: AlertSeverity::Down,
        ), '127.0.0.1');

        // 1. Valides Metrik-JSON via Bearer-Header (bevorzugt nach ASVS V14.2.1)
        $payloadOk = json_encode([
            'status' => 'up',
            'message' => 'Backup abgeschlossen',
            'duration_ms' => 1450,
            'metrics' => [
                'disk_percent' => ['value' => 72.5, 'unit' => '%'],
                'cpu_temp' => ['value' => 48, 'unit' => '°C'],
                'raid_status' => 'ONLINE',
                'backup_ok' => true,
            ],
        ], JSON_THROW_ON_ERROR);

        $resOk = $this->sendApi($app, '/api/v1/heartbeat', $payloadOk, ['Authorization' => 'Bearer ' . $token]);
        self::assertSame(200, $resOk->getStatusCode());
        self::assertSame('application/json; charset=UTF-8', $resOk->getHeaderLine('Content-Type'));
        self::assertSame('', $resOk->getHeaderLine('Set-Cookie'));
        /** @var mixed $bodyOk */
        $bodyOk = json_decode((string) $resOk->getBody(), true);
        self::assertIsArray($bodyOk);
        self::assertTrue($bodyOk['ok']);
        self::assertSame('up', $bodyOk['status']);
        self::assertSame(4, $bodyOk['metrics_stored']);
        self::assertSame(0, $bodyOk['triggered_rules']);

        self::assertSame(DeviceStatus::Up, $this->reloadDevice($em, $deviceId)->getStatus());
        self::assertSame(4, (int) $connection->fetchOne('SELECT COUNT(*) FROM device_metrics WHERE device_id = ?', [$deviceId]));
        self::assertSame(1450, (int) $connection->fetchOne('SELECT duration_ms FROM pings ORDER BY id DESC LIMIT 1'));
        self::assertSame('Backup abgeschlossen', $connection->fetchOne('SELECT body_excerpt FROM pings ORDER BY id DESC LIMIT 1'));

        // 2. Schwellwert-Trigger WARNING (`disk_percent = 86 > 80`)
        $payloadWarn = json_encode([
            'status' => 'up',
            'metrics' => ['disk_percent' => ['value' => 86.0, 'unit' => '%']],
        ], JSON_THROW_ON_ERROR);
        $resWarn = $this->sendApi($app, '/api/v1/heartbeat', $payloadWarn, ['Authorization' => 'Bearer ' . $token]);
        self::assertSame(200, $resWarn->getStatusCode());
        /** @var mixed $bodyWarn */
        $bodyWarn = json_decode((string) $resWarn->getBody(), true);
        self::assertIsArray($bodyWarn);
        self::assertSame('warning', $bodyWarn['status']);
        self::assertSame(1, $bodyWarn['triggered_rules']);
        self::assertSame(DeviceStatus::Warning, $this->reloadDevice($em, $deviceId)->getStatus());

        // 3. Schwellwert-Trigger DOWN (`disk_percent = 97 >= 95` löst Warning + Down aus -> Down dominiert)
        $payloadDown = json_encode([
            'status' => 'up',
            'metrics' => ['disk_percent' => ['value' => 97, 'unit' => '%']],
        ], JSON_THROW_ON_ERROR);
        $resDown = $this->sendApi($app, '/api/v1/heartbeat', $payloadDown, ['Authorization' => 'Bearer ' . $token]);
        self::assertSame(200, $resDown->getStatusCode());
        /** @var mixed $bodyDown */
        $bodyDown = json_decode((string) $resDown->getBody(), true);
        self::assertIsArray($bodyDown);
        self::assertSame('down', $bodyDown['status']);
        self::assertSame(2, $bodyDown['triggered_rules']);
        self::assertSame(DeviceStatus::Down, $this->reloadDevice($em, $deviceId)->getStatus());

        // 4. Pfad-Token-Fallback (`/api/v1/heartbeat/{token}`) -> Recovery zurück auf UP
        $payloadRecover = json_encode([
            'metrics' => ['disk_percent' => ['value' => 50, 'unit' => '%']],
        ], JSON_THROW_ON_ERROR);
        $resRecover = $this->sendApi($app, '/api/v1/heartbeat/' . $token, $payloadRecover);
        self::assertSame(200, $resRecover->getStatusCode());
        self::assertSame(DeviceStatus::Up, $this->reloadDevice($em, $deviceId)->getStatus());

        // 5. `exit_code: 2` ohne expliziten `status` -> Signal `fail` / Status `DOWN`
        $resExitFail = $this->sendApi($app, '/api/v1/heartbeat', '{"exit_code":2,"message":"rsync failed"}', ['Authorization' => 'Bearer ' . $token]);
        self::assertSame(200, $resExitFail->getStatusCode());
        self::assertSame(DeviceStatus::Down, $this->reloadDevice($em, $deviceId)->getStatus());
    }

    public function testInvalidJsonSchemaLimitsAuthToggleAndRateLimit(): void
    {
        [$app, , , $device, , $settings] = $this->bootstrap();
        $token = $device->getPingToken();
        $auth = ['Authorization' => 'Bearer ' . $token];

        // 1. Ungültiges JSON, leerer Body, JSON-Liste, unbekannte Felder, falsche Typen -> alle 400
        $invalidBodies = [
            '',
            '{not valid json',
            '[1, 2, 3]',
            '{"status":"up","unknown_field":123}',
            '{"status":"invalid_status"}',
            '{"duration_ms":-5}',
            '{"duration_ms":"fast"}',
            '{"exit_code":300}',
            '{"run_id":"bad run id!"}',
            '{"metrics":[1,2,3]}',
            '{"metrics":{"invalid key!":10}}',
            '{"metrics":{"disk":{"unit":"%"}}}',
            '{"metrics":{"disk":{"value":10,"extra":true}}}',
            '{"metrics":{"disk":{"value":[1,2]}}}',
        ];

        foreach ($invalidBodies as $body) {
            $res = $this->sendApi($app, '/api/v1/heartbeat', $body, $auth);
            self::assertSame(400, $res->getStatusCode(), 'Payload hätte 400 liefern müssen: ' . $body);
            self::assertSame('application/json; charset=UTF-8', $res->getHeaderLine('Content-Type'));
            self::assertStringContainsString('"ok":false', (string) $res->getBody());
        }

        // 2. > 50 Metriken pro Ping -> 400 Bad Request (ASVS V2.3.2)
        $tooMany = [];
        for ($i = 1; $i <= 51; $i++) {
            $tooMany['metric_' . $i] = $i;
        }
        $resTooMany = $this->sendApi(
            $app,
            '/api/v1/heartbeat',
            json_encode(['metrics' => $tooMany], JSON_THROW_ON_ERROR),
            $auth,
        );
        self::assertSame(400, $resTooMany->getStatusCode());
        self::assertStringContainsString('50', (string) $resTooMany->getBody());

        // 3. Falscher Content-Type (`text/plain`) -> 415 Unsupported Media Type
        $resWrongCt = $this->sendApi($app, '/api/v1/heartbeat', '{}', array_merge($auth, ['Content-Type' => 'text/plain']));
        self::assertSame(415, $resWrongCt->getStatusCode());

        // 4. Übergroßer JSON-Body (> 10 KB) -> 413 Payload Too Large
        $hugeBody = json_encode(['message' => str_repeat('X', 12000)], JSON_THROW_ON_ERROR);
        $resTooLarge = $this->sendApi($app, '/api/v1/heartbeat', $hugeBody, $auth);
        self::assertSame(413, $resTooLarge->getStatusCode());

        // 5. Fehlender/ungültiger Bearer -> 401; unbekanntes Pfad-Token -> 404
        $resNoAuth = $this->sendApi($app, '/api/v1/heartbeat', '{}');
        self::assertSame(401, $resNoAuth->getStatusCode());
        self::assertSame('Bearer', $resNoAuth->getHeaderLine('WWW-Authenticate'));

        $resWrongBearer = $this->sendApi($app, '/api/v1/heartbeat', '{}', ['Authorization' => 'Bearer invalid_token_1234567890']);
        self::assertSame(401, $resWrongBearer->getStatusCode());

        $resWrongPathToken = $this->sendApi($app, '/api/v1/heartbeat/invalid_token_1234567890', '{}');
        self::assertSame(404, $resWrongPathToken->getStatusCode());

        // 6. Deaktivierter Endpunkt -> 404
        $settings->set(SettingsService::KEY_ENDPOINT_CUSTOM_API, '0');
        self::assertSame(404, $this->sendApi($app, '/api/v1/heartbeat', '{}', $auth)->getStatusCode());
        $settings->set(SettingsService::KEY_ENDPOINT_CUSTOM_API, '1');

        // 7. GET nicht erlaubt -> 405; UI-Host -> 404; Plain HTTP -> 426
        $factory = new ServerRequestFactory();
        $getReq = $factory->createServerRequest('GET', 'https://hb.example.test/api/v1/heartbeat', ['HTTPS' => 'on'])
            ->withHeader('Host', 'hb.example.test');
        self::assertSame(405, $app->handle($getReq)->getStatusCode());

        $uiReq = $factory->createServerRequest('POST', 'https://ops.example.test/api/v1/heartbeat', ['HTTPS' => 'on'])
            ->withHeader('Host', 'ops.example.test');
        self::assertSame(404, $app->handle($uiReq)->getStatusCode());

        $httpReq = $factory->createServerRequest('POST', 'http://hb.example.test/api/v1/heartbeat')
            ->withHeader('Host', 'hb.example.test');
        self::assertSame(426, $app->handle($httpReq)->getStatusCode());

        // 8. Rate-Limit -> 429 mit Retry-After
        $settings->set(SettingsService::KEY_SECURITY_PING_RATE_LIMIT, '1');
        $first = $this->sendApi($app, '/api/v1/heartbeat', '{"status":"up"}', $auth);
        $second = $this->sendApi($app, '/api/v1/heartbeat', '{"status":"up"}', $auth);
        self::assertSame(200, $first->getStatusCode());
        self::assertSame(429, $second->getStatusCode());
        self::assertNotSame('', $second->getHeaderLine('Retry-After'));
    }

    /**
     * @param App<\Psr\Container\ContainerInterface> $app
     * @param array<string, string> $headers
     */
    private function sendApi(
        App $app,
        string $path,
        string $jsonBody,
        array $headers = [],
    ): ResponseInterface {
        $factory = new ServerRequestFactory();
        $request = $factory->createServerRequest(
            'POST',
            'https://hb.example.test' . $path,
            ['HTTPS' => 'on', 'REMOTE_ADDR' => '198.51.100.70'],
        )
            ->withHeader('Host', 'hb.example.test')
            ->withHeader('Content-Type', 'application/json; charset=UTF-8')
            ->withHeader('User-Agent', 'HomeAssistant/2026.12');

        foreach ($headers as $name => $value) {
            $request = $request->withHeader($name, $value);
        }

        $streamFactory = new StreamFactory();
        $request = $request->withBody($streamFactory->createStream($jsonBody));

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

        $device = $deviceService->create($admin, new DeviceInput($locId, 'TrueNAS Scale'), '127.0.0.1', $t0);

        return [$app, $em, $connection, $device, $admin, $settings];
    }
}
