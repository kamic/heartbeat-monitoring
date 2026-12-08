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
 * HTTP-Integrationstests für T4.5: Adapter 4 – Generischer Webhook (`/webhook/{token}`).
 *
 * Verifiziert OWASP ASVS 5.0.0 V1.1.1, V1.5.2, V2.2.1 und V4.1.1:
 * - Synology DSM (Form-URL-Encoded & Plaintext), TrueNAS (JSON), Proxmox VE (JSON + Subject-Keywords)
 *   und Home Assistant (JSON + Bearer + Metriken + Schwellwert-Regel)
 * - `PingFilterService`-Auswertung (Keywords `fail`/`success`/`ignored`, `only_post`)
 * - Sichere Deserialisierung (`V1.5.2`): Ablehnung nicht erlaubter Content-Types (z. B. XML = `415`),
 *   ungültiges JSON = `400`, übergroßes JSON = `413`, übergroßes Plaintext sauber gekappt
 * - Deaktivierter Adapter (`404`), Host-/HTTPS-Isolation (`404`/`426`) und Rate-Limit (`429`)
 */
final class WebhookAdapterTest extends TestCase
{
    public function testSynologyTrueNasProxmoxAndHomeAssistantPayloadsWithFiltersAndMetrics(): void
    {
        [$app, $em, $connection, $device, $admin] = $this->bootstrap();

        $token = $device->getPingToken();
        $deviceId = $device->getId();
        self::assertNotNull($deviceId);

        // 1. Synology DSM (Form-URL-Encoded & Plaintext) mit Keyword-Filter-Regeln
        $device->setFilterRulesJson(json_encode([
            'only_post' => true,
            'subject_keywords_fail' => ['ERROR'],
            'subject_keywords_success' => ['OK'],
            'body_keywords_fail' => ['FAILED'],
            'body_keywords_success' => ['COMPLETED'],
        ], JSON_THROW_ON_ERROR));
        $em->flush();

        // GET wird durch `only_post` ignoriert
        $resGetIgnored = $this->sendWebhook($app, 'GET', '/webhook/' . $token . '?text=COMPLETED', '', 'text/plain');
        self::assertSame(200, $resGetIgnored->getStatusCode());
        self::assertStringContainsString('"signal":"ignored"', (string) $resGetIgnored->getBody());
        self::assertSame(DeviceStatus::New, $this->reloadDevice($em, $deviceId)->getStatus());

        // Synology Form-URL-Encoded mit FAILED -> Status DOWN
        $resSynologyFail = $this->sendWebhook(
            $app,
            'POST',
            '/webhook/' . $token,
            'text=Hyper+Backup+on+DS920+FAILED%3A+destination+offline',
            'application/x-www-form-urlencoded',
        );
        self::assertSame(200, $resSynologyFail->getStatusCode());
        self::assertSame('application/json; charset=UTF-8', $resSynologyFail->getHeaderLine('Content-Type'));
        self::assertStringContainsString('"signal":"fail"', (string) $resSynologyFail->getBody());
        self::assertSame(DeviceStatus::Down, $this->reloadDevice($em, $deviceId)->getStatus());

        // Synology Plaintext mit COMPLETED -> Status UP
        $resSynologyOk = $this->sendWebhook(
            $app,
            'POST',
            '/webhook/' . $token,
            'Hyper Backup on DS920 COMPLETED successfully.',
            'text/plain; charset=UTF-8',
        );
        self::assertSame(200, $resSynologyOk->getStatusCode());
        self::assertStringContainsString('"signal":"success"', (string) $resSynologyOk->getBody());
        self::assertSame(DeviceStatus::Up, $this->reloadDevice($em, $deviceId)->getStatus());

        // Proxmox VE JSON: Subject-Keyword (`title`) "ERROR" schlägt "COMPLETED" im Body (strikte Priorität Fail > Success)
        $proxmoxFail = json_encode([
            'title' => 'vzdump backup ERROR (pve1)',
            'severity' => 'info',
            'message' => 'Task summary: 2 COMPLETED, 1 failed',
        ], JSON_THROW_ON_ERROR);
        $resProxmoxFail = $this->sendWebhook($app, 'POST', '/webhook/' . $token, $proxmoxFail, 'application/json');
        self::assertSame(200, $resProxmoxFail->getStatusCode());
        self::assertStringContainsString('"signal":"fail"', (string) $resProxmoxFail->getBody());
        self::assertSame(DeviceStatus::Down, $this->reloadDevice($em, $deviceId)->getStatus());

        // Proxmox VE JSON: Subject-Keyword "OK" -> Recovery zurück auf UP
        $proxmoxOk = json_encode([
            'title' => 'vzdump backup OK (pve1)',
            'severity' => 'info',
            'message' => 'All VMs backed up',
        ], JSON_THROW_ON_ERROR);
        $resProxmoxOk = $this->sendWebhook($app, 'POST', '/webhook/' . $token, $proxmoxOk, 'application/json');
        self::assertSame(200, $resProxmoxOk->getStatusCode());
        self::assertSame(DeviceStatus::Up, $this->reloadDevice($em, $deviceId)->getStatus());

        // Filter-Regeln für TrueNAS & Home-Assistant-Tests ohne Keyword-Zwang zurücksetzen
        $reloaded = $this->reloadDevice($em, $deviceId);
        $reloaded->setFilterRulesJson(null);
        $em->flush();

        // 2. TrueNAS Alert Webhook (JSON mit `level: CRITICAL`) -> automatisch Status DOWN
        $truenasAlert = json_encode([
            'title' => 'TrueNAS Alert',
            'level' => 'CRITICAL',
            'text' => 'Pool tank state is DEGRADED',
        ], JSON_THROW_ON_ERROR);
        $resTruenas = $this->sendWebhook($app, 'POST', '/webhook/' . $token, $truenasAlert, 'application/json');
        self::assertSame(200, $resTruenas->getStatusCode());
        self::assertStringContainsString('"signal":"fail"', (string) $resTruenas->getBody());
        self::assertSame(DeviceStatus::Down, $this->reloadDevice($em, $deviceId)->getStatus());

        // 3. Home Assistant JSON-Webhook (Bearer-Auth + Metriken + Schwellwert-Regel -> WARNING)
        /** @var MetricRuleService $metricRuleService */
        $metricRuleService = $app->getContainer()->get(MetricRuleService::class);
        $metricRuleService->create($admin, $deviceId, new MetricRuleInput(
            metricKey: 'oil_percent',
            operator: MetricOperator::LessThan,
            thresholdValue: '20',
            severity: AlertSeverity::Warning,
        ), '127.0.0.1');

        $haPayload = json_encode([
            'status' => 'up',
            'title' => 'Heizung',
            'message' => 'Ölstand niedrig',
            'metrics' => [
                'oil_percent' => ['value' => 15, 'unit' => '%'],
                'boiler_temp' => 58.2,
            ],
        ], JSON_THROW_ON_ERROR);
        $resHa = $this->sendWebhook(
            $app,
            'POST',
            '/webhook',
            $haPayload,
            'application/json',
            ['Authorization' => 'Bearer ' . $token],
        );
        self::assertSame(200, $resHa->getStatusCode());
        /** @var mixed $haJson */
        $haJson = json_decode((string) $resHa->getBody(), true);
        self::assertIsArray($haJson);
        self::assertTrue($haJson['ok']);
        self::assertSame('warning', $haJson['status']);
        self::assertSame(2, $haJson['metrics_stored']);
        self::assertSame(DeviceStatus::Warning, $this->reloadDevice($em, $deviceId)->getStatus());
        self::assertSame(2, (int) $connection->fetchOne('SELECT COUNT(*) FROM device_metrics WHERE device_id = ?', [$deviceId]));
    }

    public function testSafeDeserializationContentTypesLimitsToggleHostIsolationAndRateLimit(): void
    {
        [$app, , $connection, $device, , $settings] = $this->bootstrap();
        $token = $device->getPingToken();

        // 1. ASVS V1.5.2: Nicht erlaubte Medientypen (XML, PHP-Serialisierung, Binary) -> 415
        foreach (['application/xml', 'text/xml', 'application/octet-stream', 'multipart/form-data'] as $ct) {
            $res = $this->sendWebhook($app, 'POST', '/webhook/' . $token, '<xml/>', $ct);
            self::assertSame(415, $res->getStatusCode(), 'Content-Type ' . $ct . ' muss 415 liefern.');
        }

        // 2. Ungültiges JSON oder JSON-Liste -> 400
        self::assertSame(400, $this->sendWebhook($app, 'POST', '/webhook/' . $token, '{invalid', 'application/json')->getStatusCode());
        self::assertSame(400, $this->sendWebhook($app, 'POST', '/webhook/' . $token, '[1,2,3]', 'application/json')->getStatusCode());

        // 3. Übergroßes JSON (> 10 KB) -> 413; übergroßes Plaintext (> 10 KB) -> 200 und sauber auf <= 10.240 Bytes gekappt
        $hugeJson = json_encode(['text' => str_repeat('A', 12000)], JSON_THROW_ON_ERROR);
        self::assertSame(413, $this->sendWebhook($app, 'POST', '/webhook/' . $token, $hugeJson, 'application/json')->getStatusCode());

        $hugeText = str_repeat('äöü€B', 2500);
        $resTrunc = $this->sendWebhook($app, 'POST', '/webhook/' . $token, $hugeText, 'text/plain');
        self::assertSame(200, $resTrunc->getStatusCode());
        $storedBody = (string) $connection->fetchOne('SELECT body_excerpt FROM pings ORDER BY id DESC LIMIT 1');
        self::assertLessThanOrEqual(10240, strlen($storedBody));
        self::assertTrue(mb_check_encoding($storedBody, 'UTF-8'));

        // 4. Unbekannter Token & deaktivierter Endpunkt -> 404
        self::assertSame(404, $this->sendWebhook($app, 'POST', '/webhook/wrong_token_123456789012', 'hi', 'text/plain')->getStatusCode());
        $settings->set(SettingsService::KEY_ENDPOINT_WEBHOOK, '0');
        self::assertSame(404, $this->sendWebhook($app, 'POST', '/webhook/' . $token, 'hi', 'text/plain')->getStatusCode());
        $settings->set(SettingsService::KEY_ENDPOINT_WEBHOOK, '1');

        // 5. Host- & HTTPS-Isolation
        $factory = new ServerRequestFactory();
        $uiReq = $factory->createServerRequest('POST', 'https://ops.example.test/webhook/' . $token, ['HTTPS' => 'on'])
            ->withHeader('Host', 'ops.example.test');
        self::assertSame(404, $app->handle($uiReq)->getStatusCode());

        $httpReq = $factory->createServerRequest('POST', 'http://hb.example.test/webhook/' . $token)
            ->withHeader('Host', 'hb.example.test');
        self::assertSame(426, $app->handle($httpReq)->getStatusCode());

        // 6. Rate-Limit -> 429 mit Retry-After (1 Ping aus Schritt 3 bereits im Fenster)
        $settings->set(SettingsService::KEY_SECURITY_PING_RATE_LIMIT, '2');
        $ok2 = $this->sendWebhook($app, 'POST', '/webhook/' . $token, 'ok', 'text/plain');
        $limited = $this->sendWebhook($app, 'POST', '/webhook/' . $token, 'ok', 'text/plain');
        self::assertSame(200, $ok2->getStatusCode());
        self::assertSame(429, $limited->getStatusCode());
        self::assertNotSame('', $limited->getHeaderLine('Retry-After'));
    }

    /**
     * @param App<\Psr\Container\ContainerInterface> $app
     * @param array<string, string> $headers
     */
    private function sendWebhook(
        App $app,
        string $method,
        string $pathAndQuery,
        string $body,
        string $contentType,
        array $headers = [],
    ): ResponseInterface {
        $factory = new ServerRequestFactory();
        $request = $factory->createServerRequest(
            $method,
            'https://hb.example.test' . $pathAndQuery,
            ['HTTPS' => 'on', 'REMOTE_ADDR' => '198.51.100.80'],
        )
            ->withHeader('Host', 'hb.example.test')
            ->withHeader('Content-Type', $contentType)
            ->withHeader('User-Agent', 'WebhookClient/1.0');

        foreach ($headers as $name => $value) {
            $request = $request->withHeader($name, $value);
        }

        if ($body !== '') {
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

        $device = $deviceService->create($admin, new DeviceInput($locId, 'Synology DS920'), '127.0.0.1', $t0);

        return [$app, $em, $connection, $device, $admin, $settings];
    }
}
