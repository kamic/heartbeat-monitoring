<?php

declare(strict_types=1);

namespace App\Tests\Integration\Background;

use App\Adapter\Notification\EmailNotificationAdapter;
use App\Adapter\Notification\NotificationChannelRegistry;
use App\Application\Security\AuthorizationService;
use App\Application\Service\Background\CheckEvaluatorService;
use App\Application\Service\Background\DailyDigestService;
use App\Application\Service\Background\DigestUpdateSectionProviderInterface;
use App\Application\Service\Background\RetentionService;
use App\Application\Service\Background\WatchdogService;
use App\Application\Service\Device\DeviceInput;
use App\Application\Service\Device\DeviceService;
use App\Application\Service\Heartbeat\HeartbeatIngestionService;
use App\Application\Service\Heartbeat\HeartbeatPayload;
use App\Application\Service\Location\LocationService;
use App\Application\Service\Notification\NotificationChannelInput;
use App\Application\Service\Notification\NotificationChannelService;
use App\Application\Service\RateLimiterService;
use App\Application\Service\SessionService;
use App\Application\Service\SettingsService;
use App\Bootstrap\ApplicationFactory;
use App\Domain\Entity\AuditLog;
use App\Domain\Entity\Device;
use App\Domain\Entity\DeviceMetric;
use App\Domain\Entity\Location;
use App\Domain\Entity\NotificationLog;
use App\Domain\Entity\Ping;
use App\Domain\Entity\User;
use App\Domain\Enum\AuditSeverity;
use App\Domain\Enum\DeviceStatus;
use App\Domain\Enum\HeartbeatAdapterType;
use App\Domain\Enum\NotificationChannelType;
use App\Domain\Enum\NotificationDeliveryStatus;
use App\Domain\Enum\NotificationEventType;
use App\Domain\Enum\PingSignalType;
use App\Domain\Enum\UserRole;
use App\Infrastructure\Crypto\PasswordService;
use App\Infrastructure\Http\DnsResolverInterface;
use App\Infrastructure\Http\HttpResponse;
use App\Infrastructure\Http\SafeHttpClient;
use App\Infrastructure\Logging\AuditLogger;
use App\Infrastructure\Mail\SmtpConfig;
use App\Infrastructure\Mail\SmtpMailerFactoryInterface;
use App\Infrastructure\Persistence\MigrationRunnerFactory;
use App\Tests\Support\FakeNotificationChannelAdapter;
use App\Tests\Support\RecordingHttpTransport;
use App\Tests\Support\TestDatabaseFactory;
use DateTimeImmutable;
use DateTimeZone;
use Doctrine\DBAL\Connection;
use Doctrine\ORM\EntityManagerInterface;
use PHPUnit\Framework\TestCase;
use Psr\Container\ContainerInterface;
use Psr\Log\LoggerInterface;
use Symfony\Component\Mailer\Envelope;
use Symfony\Component\Mailer\SentMessage;
use Symfony\Component\Mailer\Transport\TransportInterface;
use Symfony\Component\Mime\Email;
use Symfony\Component\Mime\RawMessage;

/**
 * Deterministische Integrationstests für T5.4: Hintergrund-Services
 * (`CheckEvaluatorService`, `DailyDigestService`, `WatchdogService`, `RetentionService`).
 *
 * Verifiziert OWASP ASVS 5.0.0 V2.3.3, V2.3.4, V8.2.2, V13.4.5, V14.2.7 und V16.5.2:
 * - Überfälliges Gerät -> `DOWN` + Alarm; Pause (Gerät & Standort) -> kein Alarm; abgelaufene Pause reaktiviert sauber
 * - Periodische Reminder nach `repeat_interval_minutes`
 * - Tagesbericht idempotent genau 1×/Tag in konfigurierter Zeitzone, Viewer-Scope-Filter & Admin-exklusiver Update-Abschnitt
 * - Outbound-Watchdog über `SafeHttpClient` inkl. Intervall-Steuerung, SSRF-Blockade & Secret-Schutz
 * - Auto-Pruning löscht exakt ältere Einträge inkl. `device_metrics`-Entkopplung vor `pings`-Löschung
 */
final class BackgroundServicesTest extends TestCase
{
    public function testCheckEvaluatorMarksOverdueDownRespectsPausesAndTriggersReminders(): void
    {
        [$container, $em, , $admin, , $loc1, $loc2] = $this->bootstrap();

        $fakePush = new FakeNotificationChannelAdapter(NotificationChannelType::Pushover);
        /** @var NotificationChannelRegistry $registry */
        $registry = $container->get(NotificationChannelRegistry::class);
        $registry->replace($fakePush);

        /** @var NotificationChannelService $channelService */
        $channelService = $container->get(NotificationChannelService::class);
        /** @var DeviceService $deviceService */
        $deviceService = $container->get(DeviceService::class);
        /** @var LocationService $locationService */
        $locationService = $container->get(LocationService::class);
        /** @var HeartbeatIngestionService $ingestion */
        $ingestion = $container->get(HeartbeatIngestionService::class);
        /** @var CheckEvaluatorService $evaluator */
        $evaluator = $container->get(CheckEvaluatorService::class);

        $t0 = new DateTimeImmutable('2026-12-08 10:00:00', new DateTimeZone('UTC'));

        $channelService->create($admin, new NotificationChannelInput(
            type: NotificationChannelType::Pushover,
            label: 'Admin Push',
            config: ['api_token' => str_repeat('a', 30), 'user_key' => str_repeat('u', 30)],
            repeatIntervalMinutes: 30,
        ), '127.0.0.1', $t0);

        $loc1Id = $loc1->getId();
        $loc2Id = $loc2->getId();
        self::assertNotNull($loc1Id);
        self::assertNotNull($loc2Id);

        // 1. Aktives Gerät: Intervall 300s + Grace 60s => fällig bei t0 + 360s (10:06:00)
        $activeDev = $deviceService->create($admin, new DeviceInput(
            locationId: $loc1Id,
            name: 'Backup-Server',
            intervalSeconds: 300,
            graceSeconds: 60,
        ), '127.0.0.1', $t0);

        // 2. Pausiertes Gerät (unbefristet)
        $pausedDev = $deviceService->create($admin, new DeviceInput(
            locationId: $loc1Id,
            name: 'Wartungs-NAS',
            intervalSeconds: 300,
            graceSeconds: 60,
        ), '127.0.0.1', $t0);

        // 3. Zeitlich pausiertes Gerät (Pause endet 10:15:00)
        $tempPausedDev = $deviceService->create($admin, new DeviceInput(
            locationId: $loc1Id,
            name: 'Kurzpause-Pi',
            intervalSeconds: 300,
            graceSeconds: 60,
        ), '127.0.0.1', $t0);

        // 4. Gerät an pausiertem Standort
        $locPausedDev = $deviceService->create($admin, new DeviceInput(
            locationId: $loc2Id,
            name: 'Graz-Router',
            intervalSeconds: 300,
            graceSeconds: 60,
        ), '127.0.0.1', $t0);

        // 5. Neues Gerät ohne Ping (`New`)
        $newDev = $deviceService->create($admin, new DeviceInput(
            locationId: $loc1Id,
            name: 'Unbenutzt',
            intervalSeconds: 300,
            graceSeconds: 60,
        ), '127.0.0.1', $t0);

        // Initialen Ping an die ersten 4 Geräte senden bei t0 (10:00:00)
        foreach ([$activeDev, $pausedDev, $tempPausedDev, $locPausedDev] as $dev) {
            $ingestion->ingest($dev, new HeartbeatPayload(
                adapter: HeartbeatAdapterType::Healthchecks,
                signal: PingSignalType::Success,
                receivedAt: $t0,
            ));
        }

        // Pausen setzen: pausedDev dauerhaft, tempPausedDev bis 10:15:00, loc2 dauerhaft
        $pausedDevId = $pausedDev->getId();
        $tempPausedDevId = $tempPausedDev->getId();
        self::assertNotNull($pausedDevId);
        self::assertNotNull($tempPausedDevId);
        $deviceService->setPause($admin, $pausedDevId, true, null, '127.0.0.1', $t0);
        $deviceService->setPause($admin, $tempPausedDevId, true, new DateTimeImmutable('2026-12-08 10:15:00', new DateTimeZone('UTC')), '127.0.0.1', $t0);
        $locationService->setPause($admin, $loc2Id, true, null, '127.0.0.1', $t0);

        // Lauf 1 bei 10:05:30 (noch innerhalb Grace Time bis 10:06:00) -> 0 Ausfälle
        $resGrace = $evaluator->evaluate(new DateTimeImmutable('2026-12-08 10:05:30', new DateTimeZone('UTC')));
        self::assertSame(5, $resGrace->checkedDevices);
        self::assertSame(0, $resGrace->markedDown);
        self::assertSame(3, $resGrace->pausedSkipped);
        self::assertSame(1, $resGrace->newSkipped);
        self::assertCount(0, $fakePush->sent);

        // Lauf 2 bei 10:06:01 (überfällig!) -> nur activeDev wird DOWN + genau 1 DOWN-Alarm
        $resOverdue = $evaluator->evaluate(new DateTimeImmutable('2026-12-08 10:06:01', new DateTimeZone('UTC')));
        self::assertSame(1, $resOverdue->markedDown);
        self::assertSame(3, $resOverdue->pausedSkipped);
        self::assertSame(1, $resOverdue->notificationsSent);
        self::assertSame([$activeDev->getId()], $resOverdue->markedDownDeviceIds);

        $em->refresh($activeDev);
        $em->refresh($pausedDev);
        $em->refresh($locPausedDev);
        $em->refresh($newDev);
        self::assertSame(DeviceStatus::Down, $activeDev->getStatus());
        self::assertSame(DeviceStatus::Up, $pausedDev->getStatus());
        self::assertSame(DeviceStatus::Up, $locPausedDev->getStatus());
        self::assertSame(DeviceStatus::New, $newDev->getStatus());
        self::assertCount(1, $fakePush->sent);
        self::assertSame(NotificationEventType::Down, $fakePush->sent[0]['message']->eventType);

        // Lauf 3 bei 10:16:00 (Pause von tempPausedDev abgelaufen, aber < 30 Min seit activeDev-Alarm)
        // -> tempPausedDev wird automatisch entpausiert und erhält eine neue Intervall+Grace-Frist (10:22:00, bleibt UP)!
        $resAfterTempPause = $evaluator->evaluate(new DateTimeImmutable('2026-12-08 10:16:00', new DateTimeZone('UTC')));
        self::assertSame(0, $resAfterTempPause->markedDown);
        self::assertSame(0, $resAfterTempPause->remindersSent);
        self::assertSame(2, $resAfterTempPause->pausedSkipped);
        $em->refresh($tempPausedDev);
        self::assertFalse($tempPausedDev->isPaused());
        self::assertSame(DeviceStatus::Up, $tempPausedDev->getStatus());
        self::assertSame('2026-12-08 10:22:00', $tempPausedDev->getNextDueAt()?->format('Y-m-d H:i:s'));
        self::assertCount(1, $fakePush->sent);

        // Lauf 3b bei 10:22:01 (neue Frist nach Pause abgelaufen ohne Ping) -> jetzt wird tempPausedDev DOWN!
        $resTempPauseOverdue = $evaluator->evaluate(new DateTimeImmutable('2026-12-08 10:22:01', new DateTimeZone('UTC')));
        self::assertSame(1, $resTempPauseOverdue->markedDown);
        self::assertSame(0, $resTempPauseOverdue->remindersSent);
        $em->refresh($tempPausedDev);
        self::assertSame(DeviceStatus::Down, $tempPausedDev->getStatus());
        self::assertCount(2, $fakePush->sent);

        // Lauf 4 bei 10:37:00 (> 30 Min seit 10:06:01 für activeDev, < 30 Min seit 10:22:01 für tempPausedDev)
        // -> genau 1 Reminder für activeDev!
        $resReminder = $evaluator->evaluate(new DateTimeImmutable('2026-12-08 10:37:00', new DateTimeZone('UTC')));
        self::assertSame(0, $resReminder->markedDown);
        self::assertSame(1, $resReminder->remindersSent);
        self::assertCount(3, $fakePush->sent);
        self::assertSame(NotificationEventType::Reminder, $fakePush->sent[2]['message']->eventType);
        self::assertSame($activeDev->getId(), $fakePush->sent[2]['message']->device?->getId());
    }

    public function testDailyDigestIsIdempotentPerDayRespectsViewerScopeAndAdminUpdateSection(): void
    {
        [$container, $em, , $admin, $viewer, $loc1, $loc2] = $this->bootstrap();

        /** @var SettingsService $settings */
        $settings = $container->get(SettingsService::class);
        $settings->setMany([
            SettingsService::KEY_SMTP_HOST => 'smtp.world4you.test',
            SettingsService::KEY_SMTP_PORT => '587',
            SettingsService::KEY_SMTP_ENCRYPTION => 'tls',
            SettingsService::KEY_SMTP_FROM_EMAIL => 'monitor@example.test',
            SettingsService::KEY_SMTP_FROM_NAME => 'Heartbeat Monitoring',
            SettingsService::KEY_DIGEST_ENABLED => '1',
            SettingsService::KEY_DIGEST_SEND_TIME => '08:00',
            SettingsService::KEY_DIGEST_TIMEZONE => 'Europe/Vienna',
        ]);

        // Beide Benutzer aktivieren den Tagesbericht
        $admin->setDailyDigestEnabled(true);
        $viewer->setDailyDigestEnabled(true);
        $em->flush();

        /** @var DeviceService $deviceService */
        $deviceService = $container->get(DeviceService::class);
        $loc1Id = $loc1->getId();
        $loc2Id = $loc2->getId();
        self::assertNotNull($loc1Id);
        self::assertNotNull($loc2Id);

        $devWien = $deviceService->create($admin, new DeviceInput(locationId: $loc1Id, name: 'Wien-NAS'), '127.0.0.1');
        $devGraz = $deviceService->create($admin, new DeviceInput(locationId: $loc2Id, name: 'Graz-Geheimserver'), '127.0.0.1');
        $devWien->updateStatus(DeviceStatus::Up);
        $devGraz->updateStatus(DeviceStatus::Down);
        $em->flush();

        /** @var \ArrayObject<int, RawMessage> $sentEmails */
        $sentEmails = new \ArrayObject();
        $emailAdapter = $this->createRecordingEmailAdapter($settings, $sentEmails);

        $notifiedCount = 0;
        $updateProvider = new class ($notifiedCount) implements DigestUpdateSectionProviderInterface {
            public function __construct(public int &$notifiedCount)
            {
            }

            public function buildAdminUpdateSection(DateTimeImmutable $utcNow): string
            {
                return '- symfony/mailer: 7.4.0 -> 7.4.1 (Minor-Update)';
            }

            public function markDigestUpdatesNotified(DateTimeImmutable $utcNow): void
            {
                $this->notifiedCount++;
            }
        };

        /** @var AuthorizationService $authz */
        $authz = $container->get(AuthorizationService::class);
        /** @var AuditLogger $auditLogger */
        $auditLogger = $container->get(AuditLogger::class);
        /** @var LoggerInterface $logger */
        $logger = $container->get(LoggerInterface::class);

        $digestService = new DailyDigestService(
            $em,
            $settings,
            $emailAdapter,
            $authz,
            $deviceService,
            $auditLogger,
            $logger,
            $updateProvider,
        );

        // 1. 07:30 CET (= 06:30 UTC) -> noch vor 08:00, nicht fällig
        $before = $digestService->sendIfDue(new DateTimeImmutable('2026-12-08 06:30:00', new DateTimeZone('UTC')));
        self::assertFalse($before->executed);
        self::assertSame('not_due_yet', $before->skippedReason);
        self::assertCount(0, $sentEmails);

        // 2. 08:05 CET (= 07:05 UTC) -> sendet an Admin & Viewer
        $sent = $digestService->sendIfDue(new DateTimeImmutable('2026-12-08 07:05:00', new DateTimeZone('UTC')));
        self::assertTrue($sent->executed);
        self::assertSame(2, $sent->recipientsTotal);
        self::assertSame(2, $sent->sentCount);
        self::assertSame(0, $sent->failedCount);
        self::assertSame('2026-12-08', $sent->digestDate);
        self::assertSame(1, $notifiedCount);
        self::assertCount(2, $sentEmails);

        /** @var array<string, Email> $byRecipient */
        $byRecipient = [];
        foreach ($sentEmails as $raw) {
            self::assertInstanceOf(Email::class, $raw);
            $byRecipient[$raw->getTo()[0]->getAddress()] = $raw;
        }

        // Admin sieht beide Standorte, Störung Graz-Geheimserver UND den Admin-Update-Abschnitt
        $adminBody = (string) $byRecipient['admin@example.test']->getTextBody();
        self::assertStringContainsString('Gesamtübersicht (2 Geräte): 1 OK | 0 Warnung | 1 Ausfall', $adminBody);
        self::assertStringContainsString('Wien: 1 OK, 0 Warnung, 0 Ausfall, 0 Pausiert', $adminBody);
        self::assertStringContainsString('Graz-Geheimserver', $adminBody);
        self::assertStringContainsString('symfony/mailer: 7.4.0 -> 7.4.1', $adminBody);

        // Viewer sieht NUR Standort Wien (1 OK), KEIN Graz / Graz-Geheimserver (IDOR V8.2.2) und KEIN Update-Abschnitt (V13.4.5)
        $viewerBody = (string) $byRecipient['viewer@example.test']->getTextBody();
        self::assertStringContainsString('Gesamtübersicht (1 Geräte): 1 OK | 0 Warnung | 0 Ausfall', $viewerBody);
        self::assertStringContainsString('Keine aktiven Störungen oder Warnungen.', $viewerBody);
        self::assertStringContainsString('Wien: 1 OK, 0 Warnung, 0 Ausfall, 0 Pausiert', $viewerBody);
        self::assertStringNotContainsString('Graz', $viewerBody);
        self::assertStringNotContainsString('Graz-Geheimserver', $viewerBody);
        self::assertStringNotContainsString('symfony/mailer', $viewerBody);

        // 3. Zweiter Aufruf am selben Tag (12:00 CET = 11:00 UTC) -> idempotent übersprungen!
        $secondSameDay = $digestService->sendIfDue(new DateTimeImmutable('2026-12-08 11:00:00', new DateTimeZone('UTC')));
        self::assertFalse($secondSameDay->executed);
        self::assertSame('already_sent_today', $secondSameDay->skippedReason);
        self::assertCount(2, $sentEmails);

        // 4. Nächster Tag 08:01 CET (= 07:01 UTC) -> sendet wieder!
        $nextDay = $digestService->sendIfDue(new DateTimeImmutable('2026-12-09 07:01:00', new DateTimeZone('UTC')));
        self::assertTrue($nextDay->executed);
        self::assertSame(2, $nextDay->sentCount);
        self::assertCount(4, $sentEmails);
    }

    public function testWatchdogServiceSendsOutboundPingRespectsIntervalAndBlocksSsrf(): void
    {
        [$container] = $this->bootstrap();

        /** @var SettingsService $settings */
        $settings = $container->get(SettingsService::class);
        /** @var LoggerInterface $logger */
        $logger = $container->get(LoggerInterface::class);

        $dnsMap = [
            'hc-ping.com' => ['93.184.216.34'],
            'internal.evil.test' => ['127.0.0.1'],
        ];
        $transport = new RecordingHttpTransport(new HttpResponse(200, 'OK'));
        $httpClient = $this->createSafeHttpClient($transport, $dnsMap);
        $watchdog = new WatchdogService($settings, $httpClient, $logger);

        $t0 = new DateTimeImmutable('2026-12-08 12:00:00', new DateTimeZone('UTC'));

        // 1. Standardmäßig deaktiviert
        $disabled = $watchdog->pingIfDue($t0);
        self::assertFalse($disabled->attempted);
        self::assertSame('disabled', $disabled->skippedReason);

        // 2. Aktivieren mit verschlüsselter Watchdog-URL (Intervall 5 Min)
        $secretWatchdogUrl = 'https://hc-ping.com/11111111-2222-4333-8444-secret-uuid';
        $settings->setMany([
            SettingsService::KEY_WATCHDOG_ENABLED => '1',
            SettingsService::KEY_WATCHDOG_URL => $secretWatchdogUrl,
            SettingsService::KEY_WATCHDOG_INTERVAL_MINUTES => '5',
        ]);

        $first = $watchdog->pingIfDue($t0);
        self::assertTrue($first->attempted);
        self::assertTrue($first->succeeded);
        self::assertSame(200, $first->statusCode);
        self::assertSame(1, $transport->getCallCount());
        self::assertSame($secretWatchdogUrl, $transport->getLastRequest()?->target->url);

        // 3. Nach 3 Minuten noch innerhalb des 5-Minuten-Intervalls -> übersprungen
        $tooSoon = $watchdog->pingIfDue($t0->modify('+3 minutes'));
        self::assertFalse($tooSoon->attempted);
        self::assertSame('interval_not_elapsed', $tooSoon->skippedReason);
        self::assertSame(1, $transport->getCallCount());

        // 4. Nach 5 Minuten -> sendet erneut
        $dueAgain = $watchdog->pingIfDue($t0->modify('+5 minutes'));
        self::assertTrue($dueAgain->attempted);
        self::assertTrue($dueAgain->succeeded);
        self::assertSame(2, $transport->getCallCount());

        // 5. SSRF-/HTTP-Blockade & Fehlerbehandlung ohne Secret-Leak
        $ssrfRes = $watchdog->testUrl('https://internal.evil.test/secret-token-xyz');
        self::assertTrue($ssrfRes->attempted);
        self::assertFalse($ssrfRes->succeeded);
        self::assertNotNull($ssrfRes->errorMessage);
        self::assertStringNotContainsString('secret-token-xyz', $ssrfRes->errorMessage);
        self::assertSame(2, $transport->getCallCount());

        $httpErrTransport = new RecordingHttpTransport(new HttpResponse(503, 'Service Unavailable'));
        $errWatchdog = new WatchdogService($settings, $this->createSafeHttpClient($httpErrTransport, $dnsMap), $logger);
        $errRes = $errWatchdog->testUrl($secretWatchdogUrl);
        self::assertTrue($errRes->attempted);
        self::assertFalse($errRes->succeeded);
        self::assertSame(503, $errRes->statusCode);
        self::assertStringNotContainsString('secret-uuid', (string) $errRes->errorMessage);
    }

    public function testRetentionServicePrunesOnlyOlderRecordsAndPreservesLongerLivedMetrics(): void
    {
        [$container, $em, $connection, $admin, , $loc1] = $this->bootstrap();

        /** @var SettingsService $settings */
        $settings = $container->get(SettingsService::class);
        /** @var DeviceService $deviceService */
        $deviceService = $container->get(DeviceService::class);
        /** @var RateLimiterService $rateLimiter */
        $rateLimiter = $container->get(RateLimiterService::class);
        /** @var SessionService $sessionService */
        $sessionService = $container->get(SessionService::class);
        /** @var RetentionService $retention */
        $retention = $container->get(RetentionService::class);

        $now = new DateTimeImmutable('2026-12-08 12:00:00', new DateTimeZone('UTC'));

        // Gezielte unterschiedliche Fristen: Pings 30d, Metriken 60d, NotificationLogs 15d, AuditLogs 90d
        $settings->setMany([
            SettingsService::KEY_RETENTION_PINGS_DAYS => '30',
            SettingsService::KEY_RETENTION_METRICS_DAYS => '60',
            SettingsService::KEY_RETENTION_NOTIFICATION_LOGS_DAYS => '15',
            SettingsService::KEY_RETENTION_AUDIT_LOGS_DAYS => '90',
        ]);

        $loc1Id = $loc1->getId();
        self::assertNotNull($loc1Id);
        $device = $deviceService->create($admin, new DeviceInput(locationId: $loc1Id, name: 'Sensor-1'), '127.0.0.1', $now);

        // Pings: 45d alt (löschen), 10d alt (behalten)
        $oldPing = new Ping($device, HeartbeatAdapterType::CustomApi, PingSignalType::Success, receivedAt: $now->modify('-45 days'));
        $freshPing = new Ping($device, HeartbeatAdapterType::CustomApi, PingSignalType::Success, receivedAt: $now->modify('-10 days'));
        $em->persist($oldPing);
        $em->persist($freshPing);

        // Metriken: 75d alt (löschen), 45d alt verknüpft mit oldPing (BEHALTEN da < 60d, ping_id wird entkoppelt!), 10d alt (behalten)
        $veryOldMetric = new DeviceMetric($device, $oldPing, 'temp_c', 20.1, null, 'C', $now->modify('-75 days'));
        $midAgeMetric = new DeviceMetric($device, $oldPing, 'temp_c', 21.5, null, 'C', $now->modify('-45 days'));
        $freshMetric = new DeviceMetric($device, $freshPing, 'temp_c', 22.0, null, 'C', $now->modify('-10 days'));
        $em->persist($veryOldMetric);
        $em->persist($midAgeMetric);
        $em->persist($freshMetric);

        // NotificationLogs: 20d alt (löschen), 5d alt (behalten)
        $oldNotif = new NotificationLog(null, $device, NotificationEventType::Down, NotificationDeliveryStatus::Sent, null, $now->modify('-20 days'));
        $freshNotif = new NotificationLog(null, $device, NotificationEventType::Up, NotificationDeliveryStatus::Sent, null, $now->modify('-5 days'));
        $em->persist($oldNotif);
        $em->persist($freshNotif);

        // AuditLogs: 120d alt (löschen), 10d alt (behalten)
        $oldAudit = new AuditLog('test.old', AuditSeverity::Info, null, null, null, null, null, $now->modify('-120 days'));
        $freshAudit = new AuditLog('test.fresh', AuditSeverity::Info, null, null, null, null, null, $now->modify('-10 days'));
        $em->persist($oldAudit);
        $em->persist($freshAudit);
        $em->flush();

        // Abgelaufener Rate-Limit-Bucket (3 Tage alt) + frischer Bucket (10 Minuten alt)
        $rateLimiter->consume('old_bucket', 10, 60, null, $now->modify('-3 days'));
        $rateLimiter->consume('fresh_bucket', 10, 60, null, $now->modify('-10 minutes'));

        // Alte abgelaufene Session (20 Tage alt) + aktive Session (jetzt)
        $sessionService->createSession($admin, '127.0.0.1', 'OldBrowser', true, $now->modify('-20 days'));
        $sessionService->createSession($admin, '127.0.0.1', 'FreshBrowser', true, $now);

        // Erster Aufruf via pruneIfDue() -> führt Pruning aus
        $result = $retention->pruneIfDue($now);
        self::assertTrue($result->executed);
        self::assertSame(1, $result->deletedPings);
        self::assertSame(1, $result->deletedMetrics);
        self::assertSame(1, $result->deletedNotificationLogs);
        self::assertSame(1, $result->deletedAuditLogs);
        self::assertSame(1, $result->deletedRateLimits);
        self::assertSame(1, $result->deletedSessions);

        // Verifikation verbleibender Zeilen in DB
        self::assertSame(1, (int) $connection->fetchOne('SELECT COUNT(*) FROM pings'));
        self::assertSame(2, (int) $connection->fetchOne('SELECT COUNT(*) FROM device_metrics'));
        self::assertSame(1, (int) $connection->fetchOne('SELECT COUNT(*) FROM device_metrics WHERE ping_id IS NULL'));
        self::assertSame(1, (int) $connection->fetchOne('SELECT COUNT(*) FROM notification_logs'));
        self::assertSame(1, (int) $connection->fetchOne('SELECT COUNT(*) FROM rate_limits'));
        self::assertSame(1, (int) $connection->fetchOne('SELECT COUNT(*) FROM user_sessions'));
        self::assertSame(0, (int) $connection->fetchOne("SELECT COUNT(*) FROM audit_logs WHERE event_type = 'test.old'"));
        self::assertSame(1, (int) $connection->fetchOne("SELECT COUNT(*) FROM audit_logs WHERE event_type = 'test.fresh'"));

        // Zweiter Aufruf am selben UTC-Tag -> idempotent übersprungen!
        $secondSameDay = $retention->pruneIfDue($now->modify('+2 hours'));
        self::assertFalse($secondSameDay->executed);
        self::assertSame('already_ran_today', $secondSameDay->skippedReason);
    }

    /**
     * @return array{0: ContainerInterface, 1: EntityManagerInterface, 2: Connection, 3: User, 4: User, 5: Location, 6: Location}
     */
    private function bootstrap(): array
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
        $hash = $passwordService->hash('CorrectHorseBatteryStaple!2026');

        $admin = new User('admin', 'admin@example.test', $hash, UserRole::Admin);
        $viewer = new User('viewer', 'viewer@example.test', $hash, UserRole::Viewer);
        $em->persist($admin);
        $em->persist($viewer);
        $em->flush();

        /** @var LocationService $locationService */
        $locationService = $container->get(LocationService::class);
        $loc1 = $locationService->create($admin, 'Wien', '127.0.0.1');
        $loc2 = $locationService->create($admin, 'Graz', '127.0.0.1');

        $viewer->assignLocation($loc1);
        $em->flush();

        return [$container, $em, $em->getConnection(), $admin, $viewer, $loc1, $loc2];
    }

    /**
     * @param \ArrayObject<int, RawMessage> $sentMessages
     */
    private function createRecordingEmailAdapter(SettingsService $settings, \ArrayObject $sentMessages): EmailNotificationAdapter
    {
        $recordingTransport = new class ($sentMessages) implements TransportInterface {
            /**
             * @param \ArrayObject<int, RawMessage> $sentMessages
             */
            public function __construct(private readonly \ArrayObject $sentMessages)
            {
            }

            public function send(RawMessage $message, ?Envelope $envelope = null): ?SentMessage
            {
                $this->sentMessages->append($message);

                return null;
            }

            public function __toString(): string
            {
                return 'mock://smtp';
            }
        };

        $factory = new class ($recordingTransport) implements SmtpMailerFactoryInterface {
            public function __construct(private readonly TransportInterface $transport)
            {
            }

            public function createTransport(SmtpConfig $config): TransportInterface
            {
                return $this->transport;
            }
        };

        return new EmailNotificationAdapter($settings, $factory);
    }

    /**
     * @param array<string, list<string>> $dnsMap
     */
    private function createSafeHttpClient(RecordingHttpTransport $transport, array $dnsMap): SafeHttpClient
    {
        $resolver = new class ($dnsMap) implements DnsResolverInterface {
            /**
             * @param array<string, list<string>> $map
             */
            public function __construct(private readonly array $map)
            {
            }

            public function resolve(string $host): array
            {
                return $this->map[strtolower($host)] ?? [];
            }
        };

        return new SafeHttpClient($resolver, $transport);
    }
}
