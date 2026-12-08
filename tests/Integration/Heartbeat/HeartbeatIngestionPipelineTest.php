<?php

declare(strict_types=1);

namespace App\Tests\Integration\Heartbeat;

use App\Adapter\Heartbeat\HeartbeatAdapterRegistry;
use App\Adapter\Heartbeat\HttpHeartbeatAdapterInterface;
use App\Application\Service\Device\DeviceInput;
use App\Application\Service\Device\DeviceService;
use App\Application\Service\Heartbeat\HeartbeatAdapterDisabledException;
use App\Application\Service\Heartbeat\HeartbeatIngestionService;
use App\Application\Service\Heartbeat\HeartbeatPayload;
use App\Application\Service\Heartbeat\HeartbeatPayloadTooLargeException;
use App\Application\Service\Heartbeat\HeartbeatRateLimitException;
use App\Application\Service\Heartbeat\HeartbeatStatusTransitionEvent;
use App\Application\Service\Heartbeat\HeartbeatTransitionListenerInterface;
use App\Application\Service\Heartbeat\HeartbeatValidationException;
use App\Application\Service\Location\LocationService;
use App\Application\Service\Metric\MetricRuleInput;
use App\Application\Service\Metric\MetricRuleService;
use App\Application\Service\Metric\MetricValue;
use App\Application\Service\SettingsService;
use App\Bootstrap\ApplicationFactory;
use App\Domain\Entity\Device;
use App\Domain\Entity\User;
use App\Domain\Enum\AlertSeverity;
use App\Domain\Enum\DeviceStatus;
use App\Domain\Enum\HeartbeatAdapterType;
use App\Domain\Enum\MetricOperator;
use App\Domain\Enum\PingSignalType;
use App\Domain\Enum\UserRole;
use App\Infrastructure\Crypto\PasswordService;
use App\Infrastructure\Persistence\MigrationRunnerFactory;
use App\Tests\Support\TestDatabaseFactory;
use DateTimeImmutable;
use DateTimeZone;
use Doctrine\DBAL\Connection;
use Doctrine\ORM\EntityManagerInterface;
use InvalidArgumentException;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use RuntimeException;
use Slim\Psr7\Factory\ResponseFactory;
use Slim\Psr7\Factory\ServerRequestFactory;
use Slim\Psr7\Factory\StreamFactory;

/**
 * Deterministische Tests für T4.1: `HeartbeatAdapterInterface`, `HeartbeatAdapterRegistry`
 * und zentrale `HeartbeatIngestionService`-Pipeline.
 *
 * Verifiziert OWASP ASVS 5.0.0 V2.3.3, V2.4.1, V4.1.1, V13.4.5 und V15.2.3:
 * - Deaktivierter oder nicht registrierter Adapter liefert strikt HTTP 404 (`Content-Type; charset=UTF-8`)
 * - Body-Größenlimit max. 10 KB: UTF-8-sichere Kappung + strikte 413-Ablehnung + Streaming-Reader
 * - Gerätebezogenes Rate-Limit 30/Min → HTTP 429 + Audit-Log (unabhängig je Gerät)
 * - Atomare Ping- & Metrik-Speicherung, Schwellwert-Übergänge, `DOWN→UP` Recovery-Event & Graceful Degradation
 */
final class HeartbeatIngestionPipelineTest extends TestCase
{
    public function testAdapterRegistryEnforcesSettingsTogglesAndReturns404WhenDisabled(): void
    {
        $config = TestDatabaseFactory::createTestConfig();
        $app = ApplicationFactory::create($config);
        $container = $app->getContainer();

        /** @var EntityManagerInterface $em */
        $em = $container->get(EntityManagerInterface::class);
        MigrationRunnerFactory::migrate($em, $config->rootPath . '/migrations', 'latest');

        /** @var SettingsService $settings */
        $settings = $container->get(SettingsService::class);
        $settings->seedDefaults();

        /** @var HeartbeatAdapterRegistry $registry */
        $registry = $container->get(HeartbeatAdapterRegistry::class);

        $stubAdapter = new class () implements HttpHeartbeatAdapterInterface {
            public function getType(): HeartbeatAdapterType
            {
                return HeartbeatAdapterType::Healthchecks;
            }

            public function getSettingKey(): string
            {
                return SettingsService::KEY_ENDPOINT_HEALTHCHECKS;
            }

            public function getLabel(): string
            {
                return 'Healthchecks.io';
            }

            public function getDescription(): string
            {
                return 'Test-Stub';
            }

            public function isHttpEndpoint(): bool
            {
                return true;
            }

            public function handleHttpRequest(
                ServerRequestInterface $request,
                ResponseInterface $response,
                array $routeArgs = [],
            ): ResponseInterface {
                $response = $response
                    ->withStatus(200)
                    ->withHeader('Content-Type', 'text/plain; charset=UTF-8');
                $response->getBody()->write('OK');

                return $response;
            }
        };

        $registry->register($stubAdapter);

        // Doppelte Registrierung desselben Adapter-Typs wird verhindert
        try {
            $registry->register($stubAdapter);
            self::fail('Doppelte Adapter-Registrierung hätte abgelehnt werden müssen.');
        } catch (InvalidArgumentException) {
            // Erwartet
        }

        $reqFactory = new ServerRequestFactory();
        $resFactory = new ResponseFactory();
        $request = $reqFactory->createServerRequest('GET', 'https://hb.example.test/ping/test');

        // 1. Aktiviert (Standard = '1') -> 200 OK
        self::assertTrue($registry->isEnabled(HeartbeatAdapterType::Healthchecks));
        $okRes = $registry->dispatchHttp(HeartbeatAdapterType::Healthchecks, $request, $resFactory->createResponse());
        self::assertSame(200, $okRes->getStatusCode());
        self::assertSame('OK', (string) $okRes->getBody());

        // 2. In app_settings deaktiviert -> strikt 404 Not Found mit Content-Type; charset=UTF-8 (ASVS V4.1.1 / V13.4.5)
        $settings->set(SettingsService::KEY_ENDPOINT_HEALTHCHECKS, '0');
        self::assertFalse($registry->isEnabled(HeartbeatAdapterType::Healthchecks));
        $disabledRes = $registry->dispatchHttp(HeartbeatAdapterType::Healthchecks, $request, $resFactory->createResponse());
        self::assertSame(404, $disabledRes->getStatusCode());
        self::assertSame('application/json; charset=UTF-8', $disabledRes->getHeaderLine('Content-Type'));
        self::assertStringContainsString('"Not Found"', (string) $disabledRes->getBody());

        // 3. Nicht registrierter Adapter liefert ebenfalls 404 (Fail-Closed, ASVS V15.2.3)
        self::assertFalse($registry->isEnabled(HeartbeatAdapterType::UptimeKuma));
        $unregisteredRes = $registry->dispatchHttp(HeartbeatAdapterType::UptimeKuma, $request, $resFactory->createResponse());
        self::assertSame(404, $unregisteredRes->getStatusCode());

        // 4. Status-Übersicht enthält alle 5 Adapter-Typen
        self::assertCount(5, $registry->getStatusOverview());
    }

    public function testBodySizeLimitTruncationStrictRejectionAndBoundedStreamReader(): void
    {
        [$container, $device] = $this->bootstrapWithDevice();

        /** @var SettingsService $settings */
        $settings = $container->get(SettingsService::class);
        /** @var HeartbeatIngestionService $ingestion */
        $ingestion = $container->get(HeartbeatIngestionService::class);
        /** @var Connection $connection */
        $connection = $container->get(Connection::class);

        $t0 = new DateTimeImmutable('2026-12-08 12:00:00', new DateTimeZone('UTC'));

        // Deaktivierter Adapter in Ingestion-Pipeline liefert 404-Exception
        $settings->set(SettingsService::KEY_ENDPOINT_WEBHOOK, '0');
        try {
            $ingestion->ingest($device, new HeartbeatPayload(
                adapter: HeartbeatAdapterType::Webhook,
                rawBody: 'hello',
                receivedAt: $t0,
            ));
            self::fail('Deaktivierter Adapter hätte HeartbeatAdapterDisabledException auslösen müssen.');
        } catch (HeartbeatAdapterDisabledException $e) {
            self::assertSame(404, $e->getCode());
        }
        $settings->set(SettingsService::KEY_ENDPOINT_WEBHOOK, '1');

        // 15 KB Body mit Multi-Byte-UTF-8-Zeichen ("äöü€" = 9 Bytes je Wiederholung)
        $oversizedUtf8 = str_repeat('äöü€A', 2000); // 20.000 Bytes > 10.240 Bytes
        self::assertGreaterThan(10240, strlen($oversizedUtf8));

        // 1. Kappungs-Modus (Standard): Body wird UTF-8-sicher auf <= 10.240 Bytes gekappt
        $truncatedResult = $ingestion->ingest($device, new HeartbeatPayload(
            adapter: HeartbeatAdapterType::Webhook,
            rawBody: $oversizedUtf8,
            receivedAt: $t0,
        ));
        self::assertTrue($truncatedResult->bodyTruncated);
        $storedBody = $truncatedResult->ping->getBodyExcerpt();
        self::assertNotNull($storedBody);
        self::assertLessThanOrEqual(10240, strlen($storedBody));
        self::assertGreaterThan(10200, strlen($storedBody));
        self::assertTrue(mb_check_encoding($storedBody, 'UTF-8'));

        $pingCountBeforeReject = (int) $connection->fetchOne('SELECT COUNT(*) FROM pings');

        // 2. Strikter Ablehnungs-Modus (`rejectOversizedBody: true`) -> HTTP 413, kein Ping gespeichert
        try {
            $ingestion->ingest($device, new HeartbeatPayload(
                adapter: HeartbeatAdapterType::CustomApi,
                rawBody: $oversizedUtf8,
                rejectOversizedBody: true,
                receivedAt: $t0->modify('+1 second'),
            ));
            self::fail('Übergroßer Body im strikten Modus hätte 413 auslösen müssen.');
        } catch (HeartbeatPayloadTooLargeException $e) {
            self::assertSame(413, $e->getCode());
            self::assertSame(10240, $e->getMaxBytes());
        }
        self::assertSame($pingCountBeforeReject, (int) $connection->fetchOne('SELECT COUNT(*) FROM pings'));

        // 3. PSR-7 Bounded-Stream-Reader kappt & lehnt speichersicher ab
        $streamFactory = new StreamFactory();
        $stream = $streamFactory->createStream($oversizedUtf8);
        $readTruncated = $ingestion->readBoundedBody($stream, 10240, rejectIfExceeded: false);
        self::assertTrue($readTruncated['truncated']);
        self::assertLessThanOrEqual(10240, strlen($readTruncated['body']));
        self::assertTrue(mb_check_encoding($readTruncated['body'], 'UTF-8'));

        try {
            $ingestion->readBoundedBody($stream, 10240, rejectIfExceeded: true);
            self::fail('Bounded Stream Reader hätte 413 werfen müssen.');
        } catch (HeartbeatPayloadTooLargeException $e) {
            self::assertSame(413, $e->getCode());
        }
    }

    public function testPerDeviceRateLimit30PerMinuteReturns429AndResetsAfterWindow(): void
    {
        [$container, $device1, $device2] = $this->bootstrapWithDevice();

        /** @var HeartbeatIngestionService $ingestion */
        $ingestion = $container->get(HeartbeatIngestionService::class);
        /** @var Connection $connection */
        $connection = $container->get(Connection::class);

        $t0 = new DateTimeImmutable('2026-12-08 12:00:00', new DateTimeZone('UTC'));

        // 30 Pings in derselben Minute sind zulässig
        for ($i = 0; $i < 30; $i++) {
            $ingestion->ingest($device1, new HeartbeatPayload(
                adapter: HeartbeatAdapterType::Healthchecks,
                remoteIp: '198.51.100.10',
                receivedAt: $t0->modify('+' . $i . ' seconds'),
            ));
        }

        // 31. Ping in derselben Minute wird mit HTTP 429 blockiert + im Audit-Log vermerkt (ASVS V2.4.1)
        try {
            $ingestion->ingest($device1, new HeartbeatPayload(
                adapter: HeartbeatAdapterType::Healthchecks,
                remoteIp: '198.51.100.10',
                receivedAt: $t0->modify('+35 seconds'),
            ));
            self::fail('31. Ping innerhalb von 60 Sekunden hätte 429 auslösen müssen.');
        } catch (HeartbeatRateLimitException $e) {
            self::assertSame(429, $e->getCode());
            self::assertGreaterThan(0, $e->getRetryAfterSeconds());
        }

        $rateLimitAuditCount = (int) $connection->fetchOne("SELECT COUNT(*) FROM audit_logs WHERE event_type = 'heartbeat.rate_limited'");
        self::assertSame(1, $rateLimitAuditCount);

        // Zweites Gerät besitzt eigenes Bucket und darf weiterhin pingen
        $dev2Result = $ingestion->ingest($device2, new HeartbeatPayload(
            adapter: HeartbeatAdapterType::Healthchecks,
            remoteIp: '198.51.100.10',
            receivedAt: $t0->modify('+36 seconds'),
        ));
        self::assertSame(DeviceStatus::Up, $dev2Result->newStatus);

        // Nach Ablauf des 60s-Fensters darf device1 wieder pingen
        $afterWindow = $ingestion->ingest($device1, new HeartbeatPayload(
            adapter: HeartbeatAdapterType::Healthchecks,
            remoteIp: '198.51.100.10',
            receivedAt: $t0->modify('+61 seconds'),
        ));
        self::assertSame(DeviceStatus::Up, $afterWindow->newStatus);
    }

    public function testMetricsStorageStatusTransitionsDownToUpRecoveryEventDurationAndPause(): void
    {
        [$container, $device, , $admin] = $this->bootstrapWithDevice();

        /** @var HeartbeatIngestionService $ingestion */
        $ingestion = $container->get(HeartbeatIngestionService::class);
        /** @var MetricRuleService $metricRuleService */
        $metricRuleService = $container->get(MetricRuleService::class);
        /** @var DeviceService $deviceService */
        $deviceService = $container->get(DeviceService::class);
        /** @var Connection $connection */
        $connection = $container->get(Connection::class);

        $deviceId = $device->getId();
        self::assertNotNull($deviceId);

        $t0 = new DateTimeImmutable('2026-12-08 12:00:00', new DateTimeZone('UTC'));

        // Metrik-Regeln anlegen: > 80 = WARNING, >= 95 = DOWN
        $metricRuleService->create($admin, $deviceId, new MetricRuleInput(
            metricKey: 'disk_percent',
            operator: MetricOperator::GreaterThan,
            thresholdValue: '80',
            severity: AlertSeverity::Warning,
        ), '127.0.0.1', $t0);
        $metricRuleService->create($admin, $deviceId, new MetricRuleInput(
            metricKey: 'disk_percent',
            operator: MetricOperator::GreaterThanOrEqual,
            thresholdValue: '95',
            severity: AlertSeverity::Down,
        ), '127.0.0.1', $t0);

        // Listener aufzeichnen + fehlerhaften Listener für Graceful Degradation hinzufügen
        $recordedEvents = new class () implements HeartbeatTransitionListenerInterface {
            /** @var list<HeartbeatStatusTransitionEvent> */
            public array $events = [];

            public function onStatusTransition(HeartbeatStatusTransitionEvent $event): void
            {
                $this->events[] = $event;
            }
        };
        $failingListener = new class () implements HeartbeatTransitionListenerInterface {
            public function onStatusTransition(HeartbeatStatusTransitionEvent $event): void
            {
                throw new RuntimeException('Simulierter Push-Channel-Ausfall');
            }
        };
        $ingestion->addTransitionListener($recordedEvents);
        $ingestion->addTransitionListener($failingListener);

        // 1. Erst-Ping: NEW -> UP (kein Recovery-Event, kein Fehlalarm)
        $r1 = $ingestion->ingest($device, new HeartbeatPayload(
            adapter: HeartbeatAdapterType::CustomApi,
            metrics: [MetricValue::fromScalar('disk_percent', 45.0, '%')],
            receivedAt: $t0,
        ));
        self::assertSame(DeviceStatus::New, $r1->previousStatus);
        self::assertSame(DeviceStatus::Up, $r1->newStatus);
        self::assertNull($r1->transitionEvent);
        self::assertSame(1, $r1->metricsStoredCount);
        self::assertNotNull($device->getNextDueAt());
        self::assertStringContainsString('"disk_percent"', (string) $device->getLastMetricsJson());

        // 2. Schwellwert-Warnung: UP -> WARNING
        $r2 = $ingestion->ingest($device, new HeartbeatPayload(
            adapter: HeartbeatAdapterType::CustomApi,
            metrics: [MetricValue::fromScalar('disk_percent', 88.5, '%')],
            receivedAt: $t0->modify('+10 seconds'),
        ));
        self::assertSame(DeviceStatus::Warning, $r2->newStatus);
        self::assertNotNull($r2->transitionEvent);
        self::assertTrue($r2->transitionEvent->isWarning());
        self::assertFalse($r2->transitionEvent->isRecovery);
        self::assertCount(1, $r2->transitionEvent->metricMatches);

        // 3. Expliziter Fail-Ping: WARNING -> DOWN
        $r3 = $ingestion->ingest($device, new HeartbeatPayload(
            adapter: HeartbeatAdapterType::Healthchecks,
            signal: PingSignalType::Fail,
            exitCode: 1,
            rawBody: 'Backup exit 1',
            receivedAt: $t0->modify('+20 seconds'),
        ));
        self::assertSame(DeviceStatus::Down, $r3->newStatus);
        self::assertNotNull($r3->transitionEvent);
        self::assertTrue($r3->transitionEvent->isFailure());
        self::assertSame(HeartbeatStatusTransitionEvent::REASON_PING_FAIL, $r3->transitionEvent->reason);

        // 4. /start mit run_id während DOWN -> Status bleibt DOWN (erhält Recovery-Erkennung!)
        $rStart = $ingestion->ingest($device, new HeartbeatPayload(
            adapter: HeartbeatAdapterType::Healthchecks,
            signal: PingSignalType::Start,
            runId: 'job-run-42',
            receivedAt: $t0->modify('+30 seconds'),
        ));
        self::assertSame(DeviceStatus::Down, $rStart->newStatus);
        self::assertNull($rStart->transitionEvent);

        // 5. Success-Ping 3,5 Sekunden später mit gleicher run_id -> DOWN -> UP erzeugt Recovery-Event + duration_ms = 3500!
        $rRecovery = $ingestion->ingest($device, new HeartbeatPayload(
            adapter: HeartbeatAdapterType::CustomApi,
            runId: 'job-run-42',
            metrics: [MetricValue::fromScalar('disk_percent', 42.0, '%')],
            receivedAt: new DateTimeImmutable('2026-12-08 12:00:33.500000', new DateTimeZone('UTC')),
        ));
        self::assertSame(DeviceStatus::Down, $rRecovery->previousStatus);
        self::assertSame(DeviceStatus::Up, $rRecovery->newStatus);
        self::assertTrue($rRecovery->isRecovery());
        self::assertNotNull($rRecovery->transitionEvent);
        self::assertTrue($rRecovery->transitionEvent->isRecovery);
        self::assertSame(HeartbeatStatusTransitionEvent::REASON_PING_RECOVERY, $rRecovery->transitionEvent->reason);
        self::assertSame(3500, $rRecovery->ping->getDurationMs());

        // Alle 3 Transition-Events (WARNING, DOWN, RECOVERY) wurden trotz failingListener ausgeliefert
        self::assertCount(3, $recordedEvents->events);
        self::assertTrue($recordedEvents->events[2]->isRecovery);

        // Metriken wurden in `device_metrics` gespeichert (3 Pings mit Metriken)
        self::assertSame(3, (int) $connection->fetchOne('SELECT COUNT(*) FROM device_metrics WHERE device_id = ?', [$deviceId]));

        // 6. Filter-Regel (`only_post`) liefert `Ignored` -> Ping protokolliert, keine Metrik/Status-Änderung
        $device->setFilterRulesJson('{"only_post":true}');
        $rIgnored = $ingestion->ingest($device, new HeartbeatPayload(
            adapter: HeartbeatAdapterType::Healthchecks,
            httpMethod: 'GET',
            metrics: [MetricValue::fromScalar('disk_percent', 99.0, '%')],
            receivedAt: $t0->modify('+40 seconds'),
        ));
        self::assertSame(PingSignalType::Ignored, $rIgnored->effectiveSignal);
        self::assertSame(DeviceStatus::Up, $rIgnored->newStatus);
        self::assertSame(0, $rIgnored->metricsStoredCount);
        self::assertNull($rIgnored->transitionEvent);
        $device->setFilterRulesJson(null);

        // 7. Pausiertes Gerät protokolliert Ping, löst aber kein Transition-Event aus
        $deviceService->setPause($admin, $deviceId, true, null, '127.0.0.1', $t0->modify('+45 seconds'));
        $rPausedFail = $ingestion->ingest($device, new HeartbeatPayload(
            adapter: HeartbeatAdapterType::Healthchecks,
            signal: PingSignalType::Fail,
            receivedAt: $t0->modify('+50 seconds'),
        ));
        self::assertSame(DeviceStatus::Up, $rPausedFail->newStatus);
        self::assertNull($rPausedFail->transitionEvent);

        // 8. > 50 Metriken pro Ping werden abgelehnt (ASVS V2.3.2)
        $tooManyMetrics = [];
        for ($i = 1; $i <= 51; $i++) {
            $tooManyMetrics[] = MetricValue::fromScalar('m_' . $i, $i);
        }
        try {
            $ingestion->ingest($device, new HeartbeatPayload(
                adapter: HeartbeatAdapterType::CustomApi,
                metrics: $tooManyMetrics,
                receivedAt: $t0->modify('+55 seconds'),
            ));
            self::fail('Mehr als 50 Metriken pro Ping hätten abgelehnt werden müssen.');
        } catch (HeartbeatValidationException $e) {
            self::assertSame(400, $e->getCode());
        }
    }

    /**
     * @return array{0: \Psr\Container\ContainerInterface, 1: Device, 2: Device, 3: User}
     */
    private function bootstrapWithDevice(): array
    {
        $config = TestDatabaseFactory::createTestConfig();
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
        /** @var LocationService $locationService */
        $locationService = $container->get(LocationService::class);
        /** @var DeviceService $deviceService */
        $deviceService = $container->get(DeviceService::class);

        $t0 = new DateTimeImmutable('2026-12-08 11:00:00', new DateTimeZone('UTC'));
        $admin = new User('admin', 'admin@example.test', $passwordService->hash('AdminSecurePass#2026'), UserRole::Admin, $t0);
        $admin->setMustSetupMfa(false, $t0);
        $em->persist($admin);
        $em->flush();

        $loc = $locationService->create($admin, 'Wien', '127.0.0.1', $t0);
        $locId = $loc->getId();
        self::assertNotNull($locId);

        $dev1 = $deviceService->create($admin, new DeviceInput($locId, 'Backup Server'), '127.0.0.1', $t0);
        $dev2 = $deviceService->create($admin, new DeviceInput($locId, 'NAS Zweitgerät'), '127.0.0.1', $t0);

        return [$container, $dev1, $dev2, $admin];
    }
}
