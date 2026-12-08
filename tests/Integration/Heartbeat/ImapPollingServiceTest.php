<?php

declare(strict_types=1);

namespace App\Tests\Integration\Heartbeat;

use App\Adapter\Heartbeat\HeartbeatAdapterRegistry;
use App\Application\Service\Device\DeviceInput;
use App\Application\Service\Device\DeviceService;
use App\Application\Service\Heartbeat\HeartbeatIngestionService;
use App\Application\Service\Heartbeat\ImapPollingService;
use App\Application\Service\Heartbeat\ImapPollResult;
use App\Application\Service\Location\LocationService;
use App\Application\Service\SettingsService;
use App\Bootstrap\ApplicationFactory;
use App\Domain\Entity\Device;
use App\Domain\Entity\User;
use App\Domain\Enum\DeviceStatus;
use App\Domain\Enum\HeartbeatAdapterType;
use App\Domain\Enum\UserRole;
use App\Infrastructure\Crypto\PasswordService;
use App\Infrastructure\Logging\AuditLogger;
use App\Infrastructure\Mail\ImapClientException;
use App\Infrastructure\Mail\ImapClientInterface;
use App\Infrastructure\Mail\ImapConnectionConfig;
use App\Infrastructure\Mail\ImapMessage;
use App\Infrastructure\Persistence\MigrationRunnerFactory;
use App\Tests\Support\FakeImapClient;
use App\Tests\Support\TestDatabaseFactory;
use DateTimeImmutable;
use DateTimeZone;
use Doctrine\DBAL\Connection;
use Doctrine\ORM\EntityManagerInterface;
use InvalidArgumentException;
use PHPUnit\Framework\TestCase;
use Psr\Log\LoggerInterface;

/**
 * Deterministische Tests für T4.6: Adapter 5 – E-Mail-Heartbeat via IMAP (`ImapPollingService`).
 *
 * Verifiziert OWASP ASVS 5.0.0 V1.3.11, V12.3.1, V12.3.2, V15.2.2 und V16.5.2:
 * - TLS-Zwang (Klartext abgelehnt) & IMAP-Command-Injection-Schutz (CRLF/NUL abgelehnt)
 * - Zuordnung via Plus-Adressierung (`hb+<token|uuid>@...`) & Betreff-Token (`[hb:<token>]`, UUID)
 * - Absender-Whitelist (unbekannter Absender = `ignored`, kein Statuswechsel) & Subject/Body-Keywords
 * - Strikte Grenzen: max. 20 Mails/Batch & 5s-Zeitbudget inkl. sauberem Abbruch bei Timeout/TLS-Fehler
 */
final class ImapPollingServiceTest extends TestCase
{
    public function testImapConnectionConfigEnforcesTlsSanitizingAndLimits(): void
    {
        // Klartext-Verschlüsselung ist strikt verboten (ASVS V12.3.1)
        foreach (['none', 'plain', '', 'unencrypted'] as $badEnc) {
            try {
                new ImapConnectionConfig('imap.example.test', 143, $badEnc, 'user', 'secret');
                self::fail('Klartext-IMAP "' . $badEnc . '" hätte abgelehnt werden müssen.');
            } catch (InvalidArgumentException) {
                // Erwartet
            }
        }

        // CRLF-/NUL-Injection in Host, Benutzer, Passwort oder Ordner wird blockiert (ASVS V1.3.11)
        foreach ([
            ['imap.example.test' . "\r\n", 'user', 'pass', 'INBOX'],
            ['imap.example.test', "user\r\nA2 LOGOUT", 'pass', 'INBOX'],
            ['imap.example.test', 'user', "pass\nINJECT", 'INBOX'],
            ['imap.example.test', 'user', 'pass', "INBOX\r\nSELECT Trash"],
            ['imap.example.test', 'user', 'pass', 'INBOX"evil'],
        ] as [$host, $user, $pass, $folder]) {
            try {
                new ImapConnectionConfig($host, 993, 'ssl', $user, $pass, $folder);
                self::fail('IMAP-Injection-Parameter hätten abgelehnt werden müssen.');
            } catch (InvalidArgumentException) {
                // Erwartet
            }
        }

        // Timeout wird auf max. 5 s, Batch-Limit auf max. 20 geklemmt (ASVS V15.2.2)
        $cfg = new ImapConnectionConfig('IMAP.Example.Test', 993, 'SSL', 'hb@example.test', 's3cr3t"\\pw', 'INBOX/Heartbeats', 30, 100);
        self::assertSame('imap.example.test', $cfg->host);
        self::assertSame('ssl', $cfg->encryption);
        self::assertSame(5, $cfg->timeoutSeconds);
        self::assertSame(20, $cfg->maxMessages);
        self::assertSame('"s3cr3t\\"\\\\pw"', ImapConnectionConfig::quoteImapString($cfg->password));
    }

    public function testPlusAddressingSubjectTokenSenderAllowlistAndKeywordFilters(): void
    {
        [$container, $em, $connection, $settings, $device] = $this->bootstrapWithImapSettings();

        $deviceId = $device->getId();
        self::assertNotNull($deviceId);
        $token = $device->getPingToken();
        $uuid = $device->getPingUuid();

        // Alle 5 Adapter sind nun in der Registry registriert
        /** @var HeartbeatAdapterRegistry $registry */
        $registry = $container->get(HeartbeatAdapterRegistry::class);
        self::assertCount(5, $registry->getAll());
        self::assertTrue($registry->has(HeartbeatAdapterType::Email));
        self::assertFalse($registry->get(HeartbeatAdapterType::Email)?->isHttpEndpoint());

        // Filter-Regeln inkl. Absender-Allowlist, only_post (darf E-Mail NICHT blockieren!) & Keywords
        $device->setFilterRulesJson(json_encode([
            'only_post' => true,
            'allowed_senders' => ['backup@example.test', '@trusted.example'],
            'subject_keywords_fail' => ['FAILED'],
            'subject_keywords_success' => ['OK'],
            'body_keywords_fail' => ['CRITICAL'],
            'body_keywords_success' => ['COMPLETED'],
        ], JSON_THROW_ON_ERROR));
        $em->flush();

        $mockClient = $this->createMockClient([
            // 1. Plus-Adressierung (hb+<token>@...) + erlaubter Absender (Domain) + Subject-Keyword OK -> UP
            new ImapMessage(
                uid: '101',
                from: 'Synology NAS <nas@trusted.example>',
                recipients: ['hb+' . $token . '@monitoring.example'],
                subject: 'Hyper Backup OK',
                body: 'Nightly run done.',
            ),
            // 2. Betreff-Token ([hb:<token>]) + erlaubter Absender + Subject-Keyword FAILED -> DOWN
            new ImapMessage(
                uid: '102',
                from: 'backup@example.test',
                recipients: ['hb@monitoring.example'],
                subject: '[hb:' . $token . '] Backup FAILED',
                body: 'Destination unreachable',
            ),
            // 3. Plus-Adressierung mit UUID, aber UNBEKANNTER Absender -> IGNORED (Status bleibt DOWN!)
            new ImapMessage(
                uid: '103',
                from: 'Spoofed Sender <attacker@evil.example>',
                recipients: ['hb+' . $uuid . '@monitoring.example'],
                subject: 'Fake OK',
                body: 'COMPLETED',
            ),
            // 4. Unzugeordnete Spam-Mail ohne Token -> unmatched, als gesehen markiert
            new ImapMessage(
                uid: '104',
                from: 'newsletter@spam.example',
                recipients: ['hb@monitoring.example'],
                subject: 'Weekly Newsletter',
                body: 'Buy now!',
            ),
            // 5. Betreff-UUID + erlaubter Absender + Body-Keyword COMPLETED -> Recovery zurück auf UP
            new ImapMessage(
                uid: '105',
                from: 'BACKUP@EXAMPLE.TEST',
                recipients: ['hb@monitoring.example'],
                subject: 'Status report ' . $uuid,
                body: 'Archive COMPLETED cleanly',
            ),
        ]);

        $pollingService = $this->createPollingService($container, $mockClient);
        $result = $pollingService->poll(new DateTimeImmutable('2026-12-08 12:30:00', new DateTimeZone('UTC')));

        self::assertSame(ImapPollResult::STATUS_OK, $result->status);
        self::assertSame(5, $result->fetchedCount);
        self::assertSame(3, $result->processedCount);
        self::assertSame(1, $result->ignoredCount);
        self::assertSame(1, $result->unmatchedCount);
        self::assertSame(0, $result->errorCount);
        self::assertSame(['101', '102', '103', '104', '105'], $mockClient->seenUids);
        self::assertTrue($mockClient->disconnected);

        // Endstatus ist UP nach Sequenz: UP (101) -> DOWN (102) -> IGNORED/bleibt DOWN (103) -> UP (105)
        $em->clear();
        $reloaded = $em->find(Device::class, $deviceId);
        self::assertInstanceOf(Device::class, $reloaded);
        self::assertSame(DeviceStatus::Up, $reloaded->getStatus());

        $signals = $connection->fetchFirstColumn("SELECT signal_type FROM pings WHERE device_id = ? AND adapter = 'email' ORDER BY id ASC", [$deviceId]);
        self::assertSame(['success', 'fail', 'ignored', 'success'], $signals);

        // Deaktivierter Toggle -> ruft IMAP niemals auf
        $settings->set(SettingsService::KEY_ENDPOINT_EMAIL_IMAP, '0');
        $idleClient = $this->createMockClient([]);
        $disabledRes = $this->createPollingService($container, $idleClient)->poll();
        self::assertSame(ImapPollResult::STATUS_DISABLED, $disabledRes->status);
        self::assertFalse($idleClient->connected);
    }

    public function testBatchLimit20TimeoutAbortAndTlsFailureGracefulDegradation(): void
    {
        [$container, , $connection, , $device] = $this->bootstrapWithImapSettings();
        $token = $device->getPingToken();

        // 1. Batch-Limit 20: Client liefert 25 Mails -> maximal 20 werden verarbeitet (ASVS V15.2.2)
        $manyMessages = [];
        for ($i = 1; $i <= 25; $i++) {
            $manyMessages[] = new ImapMessage(
                uid: (string) $i,
                from: 'nas@example.test',
                recipients: ['hb+' . $token . '@monitoring.example'],
                subject: 'Ping ' . $i,
                body: 'OK',
            );
        }
        $batchClient = $this->createMockClient($manyMessages);
        $batchRes = $this->createPollingService($container, $batchClient)->poll(
            new DateTimeImmutable('2026-12-08 13:00:00', new DateTimeZone('UTC')),
            maxMessages: 50, // wird hart auf 20 geklemmt!
        );
        self::assertSame(ImapPollResult::STATUS_OK, $batchRes->status);
        self::assertSame(20, $batchClient->requestedLimit);
        self::assertSame(20, $batchRes->fetchedCount);
        self::assertSame(20, $batchRes->processedCount);
        self::assertTrue($batchClient->disconnected);

        // 2. Deterministisches Zeitbudget-Timeout mitten im Batch (ohne sleep!)
        $clockTicks = [1000.0, 1001.0, 1002.0, 1006.0, 1006.1]; // Deadline = 1005.0 -> Abbruch nach 2 Mails!
        $tickIndex = 0;
        $fakeClock = static function () use (&$clockTicks, &$tickIndex): float {
            $val = $clockTicks[$tickIndex] ?? 1010.0;
            $tickIndex++;

            return $val;
        };

        $midBatchClient = $this->createMockClient(array_slice($manyMessages, 0, 5));
        $midTimeoutRes = $this->createPollingService($container, $midBatchClient, $fakeClock)->poll(
            new DateTimeImmutable('2026-12-08 13:05:00', new DateTimeZone('UTC')),
            timeoutSeconds: 5,
        );
        self::assertSame(ImapPollResult::STATUS_TIMEOUT, $midTimeoutRes->status);
        self::assertSame(2, $midTimeoutRes->processedCount);
        self::assertTrue($midBatchClient->disconnected);

        // 3. Socket-Timeout beim Verbinden/Abruf -> sauberer Abbruch + Audit-Log (ASVS V16.5.2)
        $timeoutClient = $this->createFailingClient(new ImapClientException('IMAP-Lese-Timeout erreicht.', isTimeout: true));
        $timeoutRes = $this->createPollingService($container, $timeoutClient)->poll();
        self::assertSame(ImapPollResult::STATUS_TIMEOUT, $timeoutRes->status);
        self::assertSame(1, $timeoutRes->errorCount);
        self::assertTrue($timeoutClient->disconnected);

        // 4. TLS-Zertifikatsfehler -> Graceful Degradation + kein Passwort-Leak in audit_logs
        $tlsErrorClient = $this->createFailingClient(new ImapClientException('IMAP-TLS-Zertifikatsprüfung fehlgeschlagen.', isTimeout: false));
        $tlsRes = $this->createPollingService($container, $tlsErrorClient)->poll();
        self::assertSame(ImapPollResult::STATUS_ERROR, $tlsRes->status);
        self::assertTrue($tlsErrorClient->disconnected);

        $auditRows = $connection->fetchAllAssociative("SELECT event_type, details_json FROM audit_logs WHERE target_type = 'imap'");
        $eventTypes = array_column($auditRows, 'event_type');
        self::assertContains('imap.poll_timeout', $eventTypes);
        self::assertContains('imap.poll_failed', $eventTypes);
        foreach ($auditRows as $row) {
            self::assertStringNotContainsString('SuperSecretImapPassword!2026', (string) $row['details_json']);
        }
    }

    /**
     * @param (callable(): float)|null $clock
     */
    private function createPollingService(
        \Psr\Container\ContainerInterface $container,
        ImapClientInterface $client,
        ?callable $clock = null,
    ): ImapPollingService {
        /** @var SettingsService $settings */
        $settings = $container->get(SettingsService::class);
        /** @var DeviceService $deviceService */
        $deviceService = $container->get(DeviceService::class);
        /** @var HeartbeatIngestionService $ingestion */
        $ingestion = $container->get(HeartbeatIngestionService::class);
        /** @var AuditLogger $auditLogger */
        $auditLogger = $container->get(AuditLogger::class);
        /** @var LoggerInterface $logger */
        $logger = $container->get(LoggerInterface::class);

        return new ImapPollingService(
            $client,
            $settings,
            $deviceService,
            $ingestion,
            $auditLogger,
            $logger,
            $clock,
        );
    }

    /**
     * @param list<ImapMessage> $messages
     */
    private function createMockClient(array $messages): FakeImapClient
    {
        return new FakeImapClient($messages);
    }

    private function createFailingClient(ImapClientException $exception): FakeImapClient
    {
        return new FakeImapClient([], $exception);
    }

    /**
     * @return array{0: \Psr\Container\ContainerInterface, 1: EntityManagerInterface, 2: Connection, 3: SettingsService, 4: Device}
     */
    private function bootstrapWithImapSettings(): array
    {
        $config = TestDatabaseFactory::createTestConfig();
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
        $settings->setMany([
            SettingsService::KEY_ENDPOINT_EMAIL_IMAP => '1',
            SettingsService::KEY_IMAP_HOST => 'imap.example.test',
            SettingsService::KEY_IMAP_PORT => '993',
            SettingsService::KEY_IMAP_ENCRYPTION => 'ssl',
            SettingsService::KEY_IMAP_USERNAME => 'hb@monitoring.example',
            SettingsService::KEY_IMAP_PASSWORD => 'SuperSecretImapPassword!2026',
            SettingsService::KEY_IMAP_FOLDER => 'INBOX',
        ]);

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

        $device = $deviceService->create($admin, new DeviceInput($locId, 'Mail-Only NAS'), '127.0.0.1', $t0);

        return [$container, $em, $connection, $settings, $device];
    }
}
