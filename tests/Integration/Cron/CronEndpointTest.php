<?php

declare(strict_types=1);

namespace App\Tests\Integration\Cron;

use App\Adapter\Notification\EmailNotificationAdapter;
use App\Application\Security\AuthorizationService;
use App\Application\Service\Background\CheckEvaluatorService;
use App\Application\Service\Background\DailyDigestService;
use App\Application\Service\Background\RetentionService;
use App\Application\Service\Background\WatchdogService;
use App\Application\Service\Cron\CronLockService;
use App\Application\Service\Cron\CronRunnerService;
use App\Application\Service\Cron\CronRunResult;
use App\Application\Service\Cron\CronUpdateCheckRunnerInterface;
use App\Application\Service\Cron\CronUpdateCheckSummary;
use App\Application\Service\Device\DeviceInput;
use App\Application\Service\Device\DeviceService;
use App\Application\Service\Heartbeat\HeartbeatIngestionService;
use App\Application\Service\Heartbeat\ImapPollingService;
use App\Application\Service\Location\LocationService;
use App\Application\Service\RateLimiterService;
use App\Application\Service\SessionService;
use App\Application\Service\SettingsService;
use App\Bootstrap\ApplicationFactory;
use App\Domain\Entity\Device;
use App\Domain\Entity\Location;
use App\Domain\Entity\Ping;
use App\Domain\Entity\User;
use App\Http\Middleware\SecurityHeadersMiddleware;
use App\Domain\Enum\DeviceStatus;
use App\Domain\Enum\HeartbeatAdapterType;
use App\Domain\Enum\PingSignalType;
use App\Domain\Enum\UserRole;
use App\Infrastructure\Crypto\CryptoService;
use App\Infrastructure\Crypto\PasswordService;
use App\Infrastructure\Crypto\TokenGenerator;
use App\Infrastructure\Http\DnsResolverInterface;
use App\Infrastructure\Http\HttpResponse;
use App\Infrastructure\Http\SafeHttpClient;
use App\Infrastructure\Logging\AuditLogger;
use App\Infrastructure\Mail\ImapClientInterface;
use App\Infrastructure\Mail\ImapConnectionConfig;
use App\Infrastructure\Mail\ImapMessage;
use App\Infrastructure\Mail\SmtpConfig;
use App\Infrastructure\Mail\SmtpMailerFactoryInterface;
use App\Infrastructure\Persistence\MigrationRunnerFactory;
use App\Tests\Support\RecordingHttpTransport;
use App\Tests\Support\TestDatabaseFactory;
use DateTimeImmutable;
use DateTimeZone;
use Doctrine\DBAL\Connection;
use Doctrine\ORM\EntityManagerInterface;
use Monolog\Handler\TestHandler;
use Monolog\Level;
use Monolog\Logger;
use PHPUnit\Framework\TestCase;
use Psr\Container\ContainerInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Log\LoggerInterface;
use RuntimeException;
use Slim\App;
use Slim\Psr7\Factory\ServerRequestFactory;
use Symfony\Component\Mailer\Envelope;
use Symfony\Component\Mailer\SentMessage;
use Symfony\Component\Mailer\Transport\TransportInterface;
use Symfony\Component\Mime\Email;
use Symfony\Component\Mime\RawMessage;

/**
 * HTTP- & Service-Integrationstests für T5.5: Externer Cron-Endpunkt (`POST /cron/run`).
 *
 * Verifiziert OWASP ASVS 5.0.0 V2.3.4, V2.4.1, V3.5.4, V4.1.2, V11.2.4, V13.4.5, V14.2.1, V15.1.3, V15.2.2 & V16.5.2:
 * - Authentifizierung via `Authorization: Bearer` mit `hash_equals` gegen `cron.token_hash` (Query-Param abgelehnt)
 * - Fehlender/falscher Token -> `401` + `WWW-Authenticate: Bearer` + Audit-Log ohne Token-Klartext + Brute-Force `429`
 * - Host- & HTTPS-Isolation: Klartext-HTTP -> `426`, UI-Host -> `404`, `GET` -> `405`, niemals `Set-Cookie`
 * - Atomarer DB-Mutex (`cron_locks`): paralleler Lauf sauber als `skipped_locked` (HTTP `200`, < 1 KB) übersprungen,
 *   abgelaufener Lock automatisch übernommen und sauber freigegeben
 * - Vollständiger 6-Stufen-Durchlauf (IMAP -> Evaluator -> Watchdog -> Digest -> Retention -> Update-Hook),
 *   Token-Rotation, Zeitbudget-Steuerung (< 15 s) und Graceful Degradation
 */
final class CronEndpointTest extends TestCase
{
    public function testBearerAuthHostIsolationHttpsEnforcementAndBruteForceProtection(): void
    {
        [$app, , $connection, , , $cronToken] = $this->bootstrap();

        // 1. Fehlender Authorization-Header -> 401 + WWW-Authenticate: Bearer + Audit-Log
        $resMissing = $this->sendCron($app, 'POST', '/cron/run');
        self::assertSame(401, $resMissing->getStatusCode());
        self::assertSame('Bearer', $resMissing->getHeaderLine('WWW-Authenticate'));
        self::assertSame('application/json; charset=UTF-8', $resMissing->getHeaderLine('Content-Type'));
        self::assertSame('', $resMissing->getHeaderLine('Set-Cookie'));
        self::assertSame(SecurityHeadersMiddleware::CACHE_CONTROL_NO_STORE, $resMissing->getHeaderLine('Cache-Control'));

        // 2. Falscher Bearer-Token -> 401 + Audit-Log enthält NICHT den falschen Token
        $wrongToken = 'wrong-secret-cron-token-1234567890abcdef';
        $resWrong = $this->sendCron($app, 'POST', '/cron/run', ['Authorization' => 'Bearer ' . $wrongToken]);
        self::assertSame(401, $resWrong->getStatusCode());

        $auditDetails = $connection->fetchOne(
            "SELECT details_json FROM audit_logs WHERE event_type = 'cron.auth_failed' ORDER BY id DESC LIMIT 1",
        );
        self::assertIsString($auditDetails);
        self::assertStringNotContainsString($wrongToken, $auditDetails);
        self::assertStringContainsString('invalid_token', $auditDetails);

        // 3. Token nur im Query-String (ASVS V14.2.1) -> 401 abgelehnt
        $resQuery = $this->sendCron($app, 'POST', '/cron/run?token=' . $cronToken);
        self::assertSame(401, $resQuery->getStatusCode());

        // 4. Klartext-HTTP auf Ping-/Cron-Host (ASVS V4.1.2) -> 426 Upgrade Required
        $resHttp = $this->sendCron(
            $app,
            'POST',
            '/cron/run',
            ['Authorization' => 'Bearer ' . $cronToken],
            scheme: 'http',
        );
        self::assertSame(426, $resHttp->getStatusCode());

        // 5. Aufruf über UI-Subdomain (ASVS V3.5.4) -> 404 Not Found
        $resUiHost = $this->sendCron(
            $app,
            'POST',
            '/cron/run',
            ['Authorization' => 'Bearer ' . $cronToken],
            host: 'ops.example.test',
        );
        self::assertSame(404, $resUiHost->getStatusCode());

        // 6. GET statt POST -> 405 Method Not Allowed
        $resGet = $this->sendCron(
            $app,
            'GET',
            '/cron/run',
            ['Authorization' => 'Bearer ' . $cronToken],
        );
        self::assertSame(405, $resGet->getStatusCode());

        // 7. Brute-Force-Schutz (ASVS V2.4.1): >20 Fehlversuche von derselben IP -> 429 mit Retry-After
        $lastStatus = 401;
        $retryAfter = '';
        for ($i = 0; $i < 22; $i++) {
            $resAttempt = $this->sendCron(
                $app,
                'POST',
                '/cron/run',
                ['Authorization' => 'Bearer invalid-brute-force-token-000000'],
                remoteAddr: '198.51.100.77',
            );
            $lastStatus = $resAttempt->getStatusCode();
            $retryAfter = $resAttempt->getHeaderLine('Retry-After');
            if ($lastStatus === 429) {
                break;
            }
        }
        self::assertSame(429, $lastStatus);
        self::assertGreaterThan(0, (int) $retryAfter);

        // 8. Gültiger Aufruf von anderer IP funktioniert sofort (200 OK, < 1 KB, kein Set-Cookie)
        $resOk = $this->sendCron(
            $app,
            'POST',
            '/cron/run',
            ['Authorization' => 'Bearer ' . $cronToken],
            remoteAddr: '203.0.113.10',
        );
        self::assertSame(200, $resOk->getStatusCode());
        self::assertSame('', $resOk->getHeaderLine('Set-Cookie'));
        $rawJson = (string) $resOk->getBody();
        self::assertLessThan(1024, strlen($rawJson));

        /** @var array<string, mixed> $decoded */
        $decoded = json_decode($rawJson, true, 16, JSON_THROW_ON_ERROR);
        self::assertTrue($decoded['ok']);
        self::assertSame(CronRunResult::STATUS_OK, $decoded['status']);
    }

    public function testAtomicLockSkipsConcurrentRunRecoversExpiredLockAndSupportsTokenRotation(): void
    {
        [$app, $em, $connection, $admin, $location, $cronToken] = $this->bootstrap();
        $container = $app->getContainer();
        self::assertInstanceOf(ContainerInterface::class, $container);

        /** @var DeviceService $deviceService */
        $deviceService = $container->get(DeviceService::class);
        /** @var CronLockService $lockService */
        $lockService = $container->get(CronLockService::class);
        /** @var CronRunnerService $cronRunner */
        $cronRunner = $container->get(CronRunnerService::class);

        $locationId = $location->getId();
        $adminId = $admin->getId();
        self::assertNotNull($locationId);
        self::assertNotNull($adminId);

        // Überfälliges Gerät anlegen (next_due_at in der Vergangenheit)
        $device = $deviceService->create($admin, new DeviceInput(
            locationId: $locationId,
            name: 'Cron-Test-NAS',
            intervalSeconds: 300,
            graceSeconds: 60,
        ), '127.0.0.1');
        $deviceId = $device->getId();
        self::assertNotNull($deviceId);

        $past = (new DateTimeImmutable('now', new DateTimeZone('UTC')))->modify('-10 minutes');
        $device->updateStatus(DeviceStatus::Up, $past);
        $device->setNextDueAt($past->modify('+5 minutes'));
        $em->flush();

        // 1. Aktiven Lock direkt erwerben -> paralleler POST /cron/run wird sauber übersprungen
        self::assertTrue($lockService->acquire(CronLockService::LOCK_MAIN, 60));
        self::assertFalse($lockService->acquire(CronLockService::LOCK_MAIN, 60));

        $resSkipped = $this->sendCron($app, 'POST', '/cron/run', ['Authorization' => 'Bearer ' . $cronToken]);
        self::assertSame(200, $resSkipped->getStatusCode());
        $skippedBody = (string) $resSkipped->getBody();
        self::assertLessThan(1024, strlen($skippedBody));

        /** @var array<string, mixed> $skippedJson */
        $skippedJson = json_decode($skippedBody, true, 16, JSON_THROW_ON_ERROR);
        self::assertTrue($skippedJson['ok']);
        self::assertSame(CronRunResult::STATUS_SKIPPED_LOCKED, $skippedJson['status']);

        // Gerät wurde wegen aktivem Lock NICHT evaluiert
        $em->clear();
        $reloaded = $em->find(Device::class, $deviceId);
        self::assertInstanceOf(Device::class, $reloaded);
        self::assertSame(DeviceStatus::Up, $reloaded->getStatus());

        // 2. Abgelaufenen Lock simulieren (z. B. nach PHP-Prozessabbruch) -> wird sauber übernommen
        $expiredAt = (new DateTimeImmutable('now', new DateTimeZone('UTC')))
            ->modify('-2 minutes')
            ->format('Y-m-d H:i:s');
        $connection->executeStatement(
            'UPDATE cron_locks SET locked_until = :expired WHERE lock_name = :name',
            ['expired' => $expiredAt, 'name' => CronLockService::LOCK_MAIN],
        );

        $resRecovered = $this->sendCron($app, 'POST', '/cron/run', ['Authorization' => 'Bearer ' . $cronToken]);
        self::assertSame(200, $resRecovered->getStatusCode());
        $recoveredBody = (string) $resRecovered->getBody();
        self::assertLessThan(1024, strlen($recoveredBody));

        /** @var array<string, mixed> $recoveredJson */
        $recoveredJson = json_decode($recoveredBody, true, 16, JSON_THROW_ON_ERROR);
        self::assertTrue($recoveredJson['ok']);
        self::assertSame(CronRunResult::STATUS_OK, $recoveredJson['status']);
        self::assertSame(1, $recoveredJson['checked']);
        self::assertSame(1, $recoveredJson['down']);

        // Gerät ist nun DOWN und der DB-Lock wurde freigegeben & mit Metadaten protokolliert
        $em->clear();
        $reloadedAfter = $em->find(Device::class, $deviceId);
        self::assertInstanceOf(Device::class, $reloadedAfter);
        self::assertSame(DeviceStatus::Down, $reloadedAfter->getStatus());

        $lockStatus = $lockService->getStatus(CronLockService::LOCK_MAIN);
        self::assertFalse($lockStatus->isCurrentlyLocked);
        self::assertTrue($lockStatus->isHealthy);
        self::assertSame(CronRunResult::STATUS_OK, $lockStatus->lastStatus);
        self::assertNotNull($lockStatus->lastRunAt);
        self::assertNotNull($lockStatus->lastDurationMs);
        self::assertSame(1, $lockStatus->meta['down'] ?? null);

        // 3. Token-Rotation invalidiert alten Token sofort und aktiviert neuen Token
        $newToken = $cronRunner->rotateCronToken($adminId, '127.0.0.1');
        self::assertNotSame($cronToken, $newToken);
        self::assertSame(64, strlen($newToken));

        self::assertSame(
            401,
            $this->sendCron($app, 'POST', '/cron/run', ['Authorization' => 'Bearer ' . $cronToken])->getStatusCode(),
        );
        self::assertSame(
            200,
            $this->sendCron($app, 'POST', '/cron/run', ['Authorization' => 'Bearer ' . $newToken])->getStatusCode(),
        );
    }

    public function testFullSixStageRunRespectsIntervalsAndStaysUnderOneKilobyte(): void
    {
        [$app, $em, $connection, $admin, $location] = $this->bootstrap();
        $container = $app->getContainer();
        self::assertInstanceOf(ContainerInterface::class, $container);

        /** @var SettingsService $settings */
        $settings = $container->get(SettingsService::class);
        /** @var DeviceService $deviceService */
        $deviceService = $container->get(DeviceService::class);
        /** @var HeartbeatIngestionService $ingestionService */
        $ingestionService = $container->get(HeartbeatIngestionService::class);
        /** @var CheckEvaluatorService $evaluator */
        $evaluator = $container->get(CheckEvaluatorService::class);
        /** @var RetentionService $retention */
        $retention = $container->get(RetentionService::class);
        /** @var CronLockService $lockService */
        $lockService = $container->get(CronLockService::class);
        /** @var CryptoService $crypto */
        $crypto = $container->get(CryptoService::class);
        /** @var TokenGenerator $tokenGenerator */
        $tokenGenerator = $container->get(TokenGenerator::class);
        /** @var AuthorizationService $authz */
        $authz = $container->get(AuthorizationService::class);
        /** @var AuditLogger $auditLogger */
        $auditLogger = $container->get(AuditLogger::class);
        /** @var LoggerInterface $logger */
        $logger = $container->get(LoggerInterface::class);

        $locationId = $location->getId();
        self::assertNotNull($locationId);

        $runNow = new DateTimeImmutable('2026-12-08 08:30:00', new DateTimeZone('UTC'));

        // Gerät A: wird per IMAP-Heartbeat auf UP gesetzt
        $imapDevice = $deviceService->create($admin, new DeviceInput(
            locationId: $locationId,
            name: 'Backup-Mail-Server',
            intervalSeconds: 3600,
            graceSeconds: 300,
        ), '127.0.0.1');
        $imapDeviceId = $imapDevice->getId();
        self::assertNotNull($imapDeviceId);

        // Gerät B: überfällig -> wird von CheckEvaluatorService auf DOWN gesetzt
        $overdueDevice = $deviceService->create($admin, new DeviceInput(
            locationId: $locationId,
            name: 'Überfälliger-Router',
            intervalSeconds: 300,
            graceSeconds: 60,
        ), '127.0.0.1');
        $overdueDeviceId = $overdueDevice->getId();
        self::assertNotNull($overdueDeviceId);
        $overdueDevice->updateStatus(DeviceStatus::Up, $runNow->modify('-20 minutes'));
        $overdueDevice->setNextDueAt($runNow->modify('-10 minutes'));

        // Veralteter Ping (> 90 Tage) für RetentionService
        $oldPing = new Ping(
            device: $overdueDevice,
            adapter: HeartbeatAdapterType::Healthchecks,
            signalType: PingSignalType::Success,
            receivedAt: $runNow->modify('-120 days'),
        );
        $em->persist($oldPing);

        // Admin für Tagesbericht aktivieren
        $admin->setDailyDigestEnabled(true);
        $em->flush();

        // Alle Stufen in app_settings aktivieren
        $settings->setMany([
            SettingsService::KEY_ENDPOINT_EMAIL_IMAP => '1',
            SettingsService::KEY_IMAP_HOST => 'imap.example.test',
            SettingsService::KEY_IMAP_PORT => '993',
            SettingsService::KEY_IMAP_ENCRYPTION => 'ssl',
            SettingsService::KEY_IMAP_USERNAME => 'hb@example.test',
            SettingsService::KEY_IMAP_PASSWORD => 'super-secret-imap-pass',
            SettingsService::KEY_IMAP_POLL_INTERVAL_MINUTES => '5',
            SettingsService::KEY_WATCHDOG_ENABLED => '1',
            SettingsService::KEY_WATCHDOG_URL => 'https://hc-ping.example.test/watchdog-secret-123',
            SettingsService::KEY_WATCHDOG_INTERVAL_MINUTES => '5',
            SettingsService::KEY_DIGEST_ENABLED => '1',
            SettingsService::KEY_DIGEST_SEND_TIME => '08:00',
            SettingsService::KEY_DIGEST_TIMEZONE => 'UTC',
            SettingsService::KEY_SMTP_HOST => 'smtp.example.test',
            SettingsService::KEY_SMTP_PORT => '587',
            SettingsService::KEY_SMTP_ENCRYPTION => 'tls',
            SettingsService::KEY_SMTP_USERNAME => 'noreply@example.test',
            SettingsService::KEY_SMTP_PASSWORD => 'super-secret-smtp-pass',
            SettingsService::KEY_SMTP_FROM_EMAIL => 'noreply@example.test',
            SettingsService::KEY_SMTP_FROM_NAME => 'Heartbeat Monitor',
        ]);

        // Mock IMAP-Client mit 1 validen Plus-Adress-Mail für Gerät A
        $imapMessages = [
            new ImapMessage(
                uid: '101',
                from: 'backup@example.test',
                recipients: ['hb+' . $imapDevice->getPingToken() . '@example.test'],
                subject: 'Backup OK',
                body: 'Alle Daten gesichert.',
                receivedAt: $runNow,
            ),
        ];
        $fakeImap = new class ($imapMessages) implements ImapClientInterface {
            public int $connectCalls = 0;

            /** @param list<ImapMessage> $messages */
            public function __construct(private array $messages)
            {
            }

            public function connect(ImapConnectionConfig $config): void
            {
                $this->connectCalls++;
            }

            public function fetchUnseenMessages(int $limit, float $deadlineTimestamp): array
            {
                return array_slice($this->messages, 0, $limit);
            }

            public function markAsSeen(string $uid): void
            {
                $this->messages = array_values(array_filter(
                    $this->messages,
                    static fn (ImapMessage $m): bool => $m->uid !== $uid,
                ));
            }

            public function disconnect(): void
            {
            }
        };

        $imapPolling = new ImapPollingService(
            $fakeImap,
            $settings,
            $deviceService,
            $ingestionService,
            $auditLogger,
            $logger,
        );

        // Mock HTTP-Transport + DNS für WatchdogService
        $transport = new RecordingHttpTransport(new HttpResponse(200, 'OK', []));
        $dns = new class () implements DnsResolverInterface {
            /** @return list<string> */
            public function resolve(string $host): array
            {
                return ['93.184.216.34'];
            }
        };
        $watchdog = new WatchdogService(
            $settings,
            new SafeHttpClient($dns, $transport, $logger),
            $logger,
        );

        // Mock SMTP-Transport für DailyDigestService
        $sentEmails = new \ArrayObject();
        $smtpFactory = new class ($sentEmails) implements SmtpMailerFactoryInterface {
            /** @param \ArrayObject<int, Email> $sentEmails */
            public function __construct(private \ArrayObject $sentEmails)
            {
            }

            public function createTransport(SmtpConfig $config): TransportInterface
            {
                $bucket = $this->sentEmails;

                return new class ($bucket) implements TransportInterface {
                    /** @param \ArrayObject<int, Email> $bucket */
                    public function __construct(private \ArrayObject $bucket)
                    {
                    }

                    public function send(RawMessage $message, ?Envelope $envelope = null): ?SentMessage
                    {
                        if ($message instanceof Email) {
                            $this->bucket->append($message);
                        }

                        return null;
                    }

                    public function __toString(): string
                    {
                        return 'fake://smtp';
                    }
                };
            }
        };
        $emailAdapter = new EmailNotificationAdapter($settings, $smtpFactory);
        $digestService = new DailyDigestService(
            $em,
            $settings,
            $emailAdapter,
            $authz,
            $deviceService,
            $auditLogger,
            $logger,
        );

        // Mock Update-Check-Runner (T5.6-Hook)
        $updateRunner = new class () implements CronUpdateCheckRunnerInterface {
            public int $calls = 0;
            public int $lastTimeout = 0;

            public function runIfDue(?DateTimeImmutable $now = null, int $timeoutSeconds = 3): CronUpdateCheckSummary
            {
                $this->calls++;
                $this->lastTimeout = $timeoutSeconds;

                return new CronUpdateCheckSummary(executed: true, updatesFound: 1, cvesFound: 0);
            }
        };

        $runner = new CronRunnerService(
            $lockService,
            $settings,
            $crypto,
            $tokenGenerator,
            $imapPolling,
            $evaluator,
            $watchdog,
            $digestService,
            $retention,
            $auditLogger,
            $logger,
            $updateRunner,
        );

        // 1. Vollständiger Durchlauf: alle 6 Stufen laufen sauber durch
        $result = $runner->run($runNow);

        self::assertSame(CronRunResult::STATUS_OK, $result->status);
        self::assertSame('ok', $result->imapStatus);
        self::assertSame(1, $result->imapProcessed);
        self::assertSame(2, $result->checkedDevices);
        self::assertSame(1, $result->markedDown);
        self::assertSame('ok', $result->watchdogStatus);
        self::assertSame('ok', $result->digestStatus);
        self::assertSame(1, $result->digestSent);
        self::assertSame('ok', $result->retentionStatus);
        self::assertGreaterThanOrEqual(1, $result->prunedTotal);
        self::assertSame('ok', $result->updatesStatus);
        self::assertFalse($result->budgetExceeded);

        self::assertSame(1, $fakeImap->connectCalls);
        self::assertSame(1, $transport->getCallCount());
        self::assertCount(1, $sentEmails);
        self::assertSame(1, $updateRunner->calls);
        self::assertLessThanOrEqual(CronRunnerService::UPDATE_CHECK_STAGE_MAX_SECONDS, $updateRunner->lastTimeout);

        // Kompakte JSON-Antwort strikt < 1 KB und ohne sensible Inhalte
        $compactJson = json_encode($result->toCompactPayload(), JSON_THROW_ON_ERROR);
        self::assertLessThan(1024, strlen($compactJson));
        self::assertStringNotContainsString('super-secret', $compactJson);
        self::assertStringNotContainsString('Backup-Mail-Server', $compactJson);

        // DB-Zustand prüfen: Gerät A = UP (via IMAP), Gerät B = DOWN (via Evaluator), alter Ping gelöscht
        $em->clear();
        $reloadedImap = $em->find(Device::class, $imapDeviceId);
        $reloadedOverdue = $em->find(Device::class, $overdueDeviceId);
        self::assertInstanceOf(Device::class, $reloadedImap);
        self::assertInstanceOf(Device::class, $reloadedOverdue);
        self::assertSame(DeviceStatus::Up, $reloadedImap->getStatus());
        self::assertSame(DeviceStatus::Down, $reloadedOverdue->getStatus());
        self::assertSame(0, (int) $connection->fetchOne(
            'SELECT COUNT(*) FROM pings WHERE device_id = :id',
            ['id' => $overdueDeviceId],
        ));

        // 2. Sofortiger zweiter Lauf 1 Minute später -> IMAP, Watchdog, Digest & Retention werden per Intervall/Tag übersprungen
        $secondResult = $runner->run($runNow->modify('+1 minute'));
        self::assertSame(CronRunResult::STATUS_OK, $secondResult->status);
        self::assertSame('skipped_interval', $secondResult->imapStatus);
        self::assertSame('skipped', $secondResult->watchdogStatus);
        self::assertSame('skipped', $secondResult->digestStatus);
        self::assertSame('skipped', $secondResult->retentionStatus);
        self::assertSame(1, $fakeImap->connectCalls);
        self::assertSame(1, $transport->getCallCount());
        self::assertCount(1, $sentEmails);
    }

    public function testTimeBudgetSkipsSecondaryStagesAndDegradesGracefullyOnStageError(): void
    {
        [$app, , , , ] = $this->bootstrap();
        $container = $app->getContainer();
        self::assertInstanceOf(ContainerInterface::class, $container);

        /** @var SettingsService $settings */
        $settings = $container->get(SettingsService::class);
        /** @var CronLockService $lockService */
        $lockService = $container->get(CronLockService::class);
        /** @var CryptoService $crypto */
        $crypto = $container->get(CryptoService::class);
        /** @var TokenGenerator $tokenGenerator */
        $tokenGenerator = $container->get(TokenGenerator::class);
        /** @var ImapPollingService $imapPolling */
        $imapPolling = $container->get(ImapPollingService::class);
        /** @var CheckEvaluatorService $evaluator */
        $evaluator = $container->get(CheckEvaluatorService::class);
        /** @var WatchdogService $watchdog */
        $watchdog = $container->get(WatchdogService::class);
        /** @var DailyDigestService $digest */
        $digest = $container->get(DailyDigestService::class);
        /** @var RetentionService $retention */
        $retention = $container->get(RetentionService::class);
        /** @var AuditLogger $auditLogger */
        $auditLogger = $container->get(AuditLogger::class);
        /** @var LoggerInterface $logger */
        $logger = $container->get(LoggerInterface::class);

        // 1. Deterministische Uhr: beim Start 100.0 s, danach sofort 113.0 s (Budget 12.0 s überschritten)
        $tick = 0;
        $clock = static function () use (&$tick): float {
            $tick++;

            return $tick === 1 ? 100.0 : 113.0;
        };

        $updateRunner = new class () implements CronUpdateCheckRunnerInterface {
            public int $calls = 0;

            public function runIfDue(?DateTimeImmutable $now = null, int $timeoutSeconds = 3): CronUpdateCheckSummary
            {
                $this->calls++;

                return new CronUpdateCheckSummary(executed: true);
            }
        };

        $budgetRunner = new CronRunnerService(
            $lockService,
            $settings,
            $crypto,
            $tokenGenerator,
            $imapPolling,
            $evaluator,
            $watchdog,
            $digest,
            $retention,
            $auditLogger,
            $logger,
            $updateRunner,
            $clock,
        );

        $budgetResult = $budgetRunner->run();
        self::assertSame(CronRunResult::STATUS_PARTIAL, $budgetResult->status);
        self::assertTrue($budgetResult->budgetExceeded);
        self::assertSame('skipped_budget', $budgetResult->watchdogStatus);
        self::assertSame('skipped_budget', $budgetResult->digestStatus);
        self::assertSame('skipped_budget', $budgetResult->retentionStatus);
        self::assertSame('skipped_budget', $budgetResult->updatesStatus);
        self::assertSame(0, $updateRunner->calls);
        self::assertFalse($lockService->getStatus()->isCurrentlyLocked);

        // 2. Graceful Degradation (ASVS V16.5.2): Exception in einer Stufe lässt Lauf nicht abstürzen & gibt Lock frei
        $failingUpdateRunner = new class () implements CronUpdateCheckRunnerInterface {
            public function runIfDue(?DateTimeImmutable $now = null, int $timeoutSeconds = 3): CronUpdateCheckSummary
            {
                throw new RuntimeException('Simulierter API-Absturz');
            }
        };

        $degradedRunner = new CronRunnerService(
            $lockService,
            $settings,
            $crypto,
            $tokenGenerator,
            $imapPolling,
            $evaluator,
            $watchdog,
            $digest,
            $retention,
            $auditLogger,
            $logger,
            $failingUpdateRunner,
        );

        $degradedResult = $degradedRunner->run();
        self::assertSame(CronRunResult::STATUS_PARTIAL, $degradedResult->status);
        self::assertSame('error', $degradedResult->updatesStatus);
        self::assertFalse($lockService->getStatus()->isCurrentlyLocked);
    }

    public function testCronLoggingRecordsSlowRunsPartialRunsLockSkipsAndSanitizedStageErrors(): void
    {
        [$app] = $this->bootstrap();
        $container = $app->getContainer();
        self::assertInstanceOf(ContainerInterface::class, $container);

        /** @var SettingsService $settings */
        $settings = $container->get(SettingsService::class);
        /** @var CronLockService $lockService */
        $lockService = $container->get(CronLockService::class);
        /** @var CryptoService $crypto */
        $crypto = $container->get(CryptoService::class);
        /** @var TokenGenerator $tokenGenerator */
        $tokenGenerator = $container->get(TokenGenerator::class);
        /** @var ImapPollingService $imapPolling */
        $imapPolling = $container->get(ImapPollingService::class);
        /** @var CheckEvaluatorService $evaluator */
        $evaluator = $container->get(CheckEvaluatorService::class);
        /** @var WatchdogService $watchdog */
        $watchdog = $container->get(WatchdogService::class);
        /** @var DailyDigestService $digest */
        $digest = $container->get(DailyDigestService::class);
        /** @var RetentionService $retention */
        $retention = $container->get(RetentionService::class);
        /** @var AuditLogger $auditLogger */
        $auditLogger = $container->get(AuditLogger::class);

        $testHandler = new TestHandler(Level::Debug);
        $testLogger = new Logger('cron-test', [$testHandler]);

        // 1. Schneller OK-Lauf (< 5 s) -> kein cron.run.*-Warning (kein Log-Spam)
        $fastRunner = new CronRunnerService(
            $lockService,
            $settings,
            $crypto,
            $tokenGenerator,
            $imapPolling,
            $evaluator,
            $watchdog,
            $digest,
            $retention,
            $auditLogger,
            $testLogger,
            null,
            static fn (): float => 100.0,
        );
        $fastResult = $fastRunner->run();
        self::assertSame(CronRunResult::STATUS_OK, $fastResult->status);
        self::assertFalse($testHandler->hasWarningRecords());

        // 2. Langsamer OK-Lauf (>= 5 s, innerhalb des 12-s-Budgets) -> cron.run.slow Warning mit Stufen-Details
        $slowTick = 0;
        $slowClock = static function () use (&$slowTick): float {
            $slowTick++;

            return $slowTick === 1 ? 100.0 : 106.2;
        };
        $slowRunner = new CronRunnerService(
            $lockService,
            $settings,
            $crypto,
            $tokenGenerator,
            $imapPolling,
            $evaluator,
            $watchdog,
            $digest,
            $retention,
            $auditLogger,
            $testLogger,
            null,
            $slowClock,
        );
        $slowResult = $slowRunner->run();
        self::assertSame(CronRunResult::STATUS_OK, $slowResult->status);
        self::assertSame(6200, $slowResult->durationMs);

        $slowWarnings = array_values(array_filter(
            $testHandler->getRecords(),
            static fn ($record): bool => $record->level === Level::Warning && $record->message === 'cron.run.slow',
        ));
        self::assertCount(1, $slowWarnings);
        self::assertSame(6200, $slowWarnings[0]->context['duration_ms'] ?? null);
        self::assertTrue($slowWarnings[0]->context['slow_run'] ?? false);
        self::assertSame('ok', $slowWarnings[0]->context['status'] ?? null);
        self::assertIsArray($slowWarnings[0]->context['stages'] ?? null);
        self::assertArrayHasKey('evaluator', $slowWarnings[0]->context['stages']);
        self::assertArrayHasKey('retention', $slowWarnings[0]->context['stages']);

        // 3. Stage-Exception mit CRLF & Secret -> bereinigtes Error-Log + cron.run.partial Warning
        $testHandler->clear();
        $failingUpdateRunner = new class () implements CronUpdateCheckRunnerInterface {
            public function runIfDue(?DateTimeImmutable $now = null, int $timeoutSeconds = 3): CronUpdateCheckSummary
            {
                throw new RuntimeException("API-Fehler\r\nAuthorization: Bearer geheimer-token-123456");
            }
        };
        $partialRunner = new CronRunnerService(
            $lockService,
            $settings,
            $crypto,
            $tokenGenerator,
            $imapPolling,
            $evaluator,
            $watchdog,
            $digest,
            $retention,
            $auditLogger,
            $testLogger,
            $failingUpdateRunner,
        );
        $partialResult = $partialRunner->run();
        self::assertSame(CronRunResult::STATUS_PARTIAL, $partialResult->status);

        $stageErrors = array_values(array_filter(
            $testHandler->getRecords(),
            static fn ($record): bool => $record->level === Level::Error && str_contains($record->message, 'UpdateCheckRunner'),
        ));
        self::assertCount(1, $stageErrors);
        $sanitizedMsg = $stageErrors[0]->context['exception_message'] ?? '';
        self::assertIsString($sanitizedMsg);
        self::assertStringContainsString('API-Fehler', $sanitizedMsg);
        self::assertStringNotContainsString("\n", $sanitizedMsg);
        self::assertStringNotContainsString("\r", $sanitizedMsg);
        self::assertStringNotContainsString('geheimer-token-123456', $sanitizedMsg);
        self::assertStringContainsString('[REDACTED]', $sanitizedMsg);

        $partialWarnings = array_values(array_filter(
            $testHandler->getRecords(),
            static fn ($record): bool => $record->level === Level::Warning && $record->message === 'cron.run.partial',
        ));
        self::assertCount(1, $partialWarnings);
        self::assertTrue($partialWarnings[0]->context['had_errors'] ?? false);
        self::assertIsArray($partialWarnings[0]->context['stages'] ?? null);
        self::assertIsArray($partialWarnings[0]->context['stages']['updates'] ?? null);
        self::assertSame('error', $partialWarnings[0]->context['stages']['updates']['status'] ?? null);

        // 4. Übersprungener Lauf wegen aktivem Lock -> cron.run.skipped_locked Warning
        $testHandler->clear();
        self::assertTrue($lockService->acquire(CronLockService::LOCK_MAIN, 60));
        $lockedResult = $fastRunner->run();
        self::assertSame(CronRunResult::STATUS_SKIPPED_LOCKED, $lockedResult->status);
        $lockWarnings = array_values(array_filter(
            $testHandler->getRecords(),
            static fn ($record): bool => $record->level === Level::Warning && $record->message === 'cron.run.skipped_locked',
        ));
        self::assertCount(1, $lockWarnings);
    }

    /**
     * @return array{0: App<ContainerInterface>, 1: EntityManagerInterface, 2: Connection, 3: User, 4: Location, 5: string}
     */
    private function bootstrap(): array
    {
        $config = TestDatabaseFactory::createTestConfig(
            singleHostMode: false,
            requireHttps: true,
        );
        $app = ApplicationFactory::create($config);
        $container = $app->getContainer();
        self::assertInstanceOf(ContainerInterface::class, $container);

        /** @var EntityManagerInterface $em */
        $em = $container->get(EntityManagerInterface::class);
        MigrationRunnerFactory::migrate($em, $config->rootPath . '/migrations', 'latest');

        /** @var SettingsService $settings */
        $settings = $container->get(SettingsService::class);
        $settings->seedDefaults();
        // Offline-Cron-Test ohne Live-Outbound-Abfragen an packagist.org/php.net
        $settings->set(SettingsService::KEY_UPDATE_CHECK_ENABLED, '0');

        /** @var TokenGenerator $tokenGenerator */
        $tokenGenerator = $container->get(TokenGenerator::class);
        /** @var CryptoService $crypto */
        $crypto = $container->get(CryptoService::class);

        $cronToken = $tokenGenerator->generateHexToken(32);
        $settings->set(SettingsService::KEY_CRON_TOKEN_HASH, $crypto->hashLookupToken($cronToken));

        /** @var PasswordService $passwordService */
        $passwordService = $container->get(PasswordService::class);
        $admin = new User(
            username: 'cronadmin',
            email: 'cronadmin@example.test',
            passwordHash: $passwordService->hash('SehrStarkesTestPasswort!2026'),
            role: UserRole::Admin,
        );
        $admin->setMustSetupMfa(false);
        $em->persist($admin);
        $em->flush();

        /** @var LocationService $locationService */
        $locationService = $container->get(LocationService::class);
        $location = $locationService->create($admin, 'Wien-Rechenzentrum', '127.0.0.1');

        return [$app, $em, $em->getConnection(), $admin, $location, $cronToken];
    }

    /**
     * @param App<ContainerInterface> $app
     * @param array<string, string> $headers
     */
    private function sendCron(
        App $app,
        string $method,
        string $path,
        array $headers = [],
        string $scheme = 'https',
        string $host = 'hb.example.test',
        string $remoteAddr = '198.51.100.10',
    ): ResponseInterface {
        $factory = new ServerRequestFactory();
        $uri = $scheme . '://' . $host . $path;
        $request = $factory->createServerRequest($method, $uri, [
            'REMOTE_ADDR' => $remoteAddr,
            'HTTPS' => $scheme === 'https' ? 'on' : 'off',
            'REQUEST_SCHEME' => $scheme,
        ]);

        foreach ($headers as $name => $value) {
            $request = $request->withHeader($name, $value);
        }

        return $app->handle($request);
    }
}
