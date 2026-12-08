<?php

declare(strict_types=1);

namespace App\Tests\Integration\Notification;

use App\Adapter\Notification\NotificationChannelRegistry;
use App\Application\Security\AuthorizationException;
use App\Application\Service\Device\DeviceInput;
use App\Application\Service\Device\DeviceService;
use App\Application\Service\Heartbeat\HeartbeatIngestionService;
use App\Application\Service\Heartbeat\HeartbeatPayload;
use App\Application\Service\Location\LocationService;
use App\Application\Service\Notification\NotificationChannelInput;
use App\Application\Service\Notification\NotificationChannelService;
use App\Application\Service\Notification\NotificationChannelValidationException;
use App\Application\Service\Notification\NotificationDispatcher;
use App\Application\Service\SettingsService;
use App\Bootstrap\ApplicationFactory;
use App\Domain\Entity\Device;
use App\Domain\Entity\Location;
use App\Domain\Entity\User;
use App\Domain\Enum\DeviceStatus;
use App\Domain\Enum\HeartbeatAdapterType;
use App\Domain\Enum\NotificationChannelType;
use App\Domain\Enum\NotificationDeliveryStatus;
use App\Domain\Enum\NotificationEventType;
use App\Domain\Enum\PingSignalType;
use App\Domain\Enum\UserRole;
use App\Infrastructure\Crypto\PasswordService;
use App\Infrastructure\Persistence\MigrationRunnerFactory;
use App\Tests\Support\FakeNotificationChannelAdapter;
use App\Tests\Support\TestDatabaseFactory;
use DateTimeImmutable;
use DateTimeZone;
use Doctrine\DBAL\Connection;
use Doctrine\ORM\EntityManagerInterface;
use PHPUnit\Framework\TestCase;

/**
 * Integrationstests für T5.1: `NotificationChannelInterface`, `NotificationChannelRegistry`,
 * `NotificationChannelService` & `NotificationDispatcher`.
 *
 * Verifiziert OWASP ASVS 5.0.0 V2.3.2, V8.2.2 und V16.5.2:
 * - Scope-Filterung (all / locations / devices) & strikte Viewer-IDOR-Grenze
 * - Quiet-Hours-Unterdrückung (inkl. Mitternacht-Übergang 22:00–07:00) & Protokollierung `suppressed_quiet`
 * - Push-Fehler → automatischer E-Mail-Fallback (`fallback_sent` + `failed` + `last_error`)
 * - Wiederholungs-Timer (`repeat_interval_minutes`) inkl. Schutz vor Alert-Storm bei Fehler
 * - Test-Versand (umgeht Quiet Hours), verschlüsselte Kanal-Config & Quota max. 20 Kanäle/Benutzer
 */
final class NotificationDispatcherTest extends TestCase
{
    public function testScopeFilteringViewerIdorQuietHoursAndRepeatTimer(): void
    {
        [$container, $em, $connection, $admin, $viewer, $loc1, $loc2, $dev1, $dev2] = $this->bootstrap();

        $pushover = new FakeNotificationChannelAdapter(NotificationChannelType::Pushover);
        $ntfy = new FakeNotificationChannelAdapter(NotificationChannelType::Ntfy);
        $email = new FakeNotificationChannelAdapter(NotificationChannelType::Email, fallbackCapable: true);

        /** @var NotificationChannelRegistry $registry */
        $registry = $container->get(NotificationChannelRegistry::class);
        $registry->register($pushover);
        $registry->register($ntfy);
        $registry->register($email);

        /** @var NotificationChannelService $channelService */
        $channelService = $container->get(NotificationChannelService::class);
        /** @var NotificationDispatcher $dispatcher */
        $dispatcher = $container->get(NotificationDispatcher::class);

        $loc1Id = $loc1->getId();
        $loc2Id = $loc2->getId();
        $dev2Id = $dev2->getId();
        self::assertNotNull($loc1Id);
        self::assertNotNull($loc2Id);
        self::assertNotNull($dev2Id);

        $tDay = new DateTimeImmutable('2026-12-08 12:00:00', new DateTimeZone('UTC')); // 13:00 CET

        // 1. Admin: Pushover für Standort 1 (mit 30-Min-Wiederholung), ntfy nur für Gerät 2
        $adminLoc1Channel = $channelService->create($admin, new NotificationChannelInput(
            type: NotificationChannelType::Pushover,
            label: 'Admin Wien Pushover',
            config: ['user_key' => 'u-secret-key', 'api_token' => 'a-secret-token'],
            repeatIntervalMinutes: 30,
            scope: ['mode' => 'locations', 'location_ids' => [$loc1Id]],
        ), '127.0.0.1', $tDay);

        $channelService->create($admin, new NotificationChannelInput(
            type: NotificationChannelType::Ntfy,
            label: 'Admin Dev2 ntfy',
            config: ['url' => 'https://ntfy.example.test/dev2'],
            scope: ['mode' => 'devices', 'device_ids' => [$dev2Id]],
        ), '127.0.0.1', $tDay);

        // Config liegt verschlüsselt in DB (`v1:`) und Klartext-Secret taucht weder in DB noch im Audit-Log auf
        self::assertStringStartsWith('v1:', $adminLoc1Channel->getConfigEnc());
        self::assertStringNotContainsString('a-secret-token', $adminLoc1Channel->getConfigEnc());
        $auditDump = implode("\n", array_map('strval', $connection->fetchFirstColumn('SELECT details_json FROM audit_logs')));
        self::assertStringNotContainsString('a-secret-token', $auditDump);

        // 2. Viewer (nur Standort 1 zugewiesen): darf keinen Kanal auf Standort 2 anlegen (ASVS V8.2.2)
        try {
            $channelService->create($viewer, new NotificationChannelInput(
                type: NotificationChannelType::Email,
                label: 'Verbotener Scope',
                config: ['to' => 'viewer@example.test'],
                scope: ['mode' => 'locations', 'location_ids' => [$loc2Id]],
            ), '198.51.100.10', $tDay);
            self::fail('Viewer hätte keinen Kanal für nicht zugewiesenen Standort anlegen dürfen.');
        } catch (NotificationChannelValidationException) {
            // Erwartet
        }

        // Viewer legt gültigen Kanal mit `mode: all` an (wird durch IDOR-Check dennoch auf Standort 1 beschränkt!)
        $channelService->create($viewer, new NotificationChannelInput(
            type: NotificationChannelType::Email,
            label: 'Viewer Mail',
            config: ['to' => 'viewer@example.test'],
            scope: ['mode' => 'all'],
        ), '198.51.100.10', $tDay);

        // 3. DOWN-Event auf dev1 (Standort 1) -> Admin-Loc1-Pushover + Viewer-Mail senden; Admin-Dev2-ntfy übersprungen
        $dev1->updateStatus(DeviceStatus::Down, $tDay);
        $em->flush();

        $summaryDev1 = $dispatcher->dispatchDeviceEvent($dev1, NotificationEventType::Down, 'Überfällig', [], $tDay);
        self::assertSame(2, $summaryDev1->sentCount);
        self::assertSame(1, $summaryDev1->skippedCount);
        self::assertCount(1, $pushover->sent);
        self::assertCount(1, $email->sent);
        self::assertCount(0, $ntfy->sent);

        // 4. DOWN-Event auf dev2 (Standort 2) -> NUR Admin-Dev2-ntfy sendet; Viewer erhält NICHTS (IDOR-Schutz!)
        $dev2->updateStatus(DeviceStatus::Down, $tDay);
        $em->flush();

        $summaryDev2 = $dispatcher->dispatchDeviceEvent($dev2, NotificationEventType::Down, 'Überfällig', [], $tDay);
        self::assertSame(1, $summaryDev2->sentCount);
        self::assertCount(1, $ntfy->sent);
        self::assertCount(1, $email->sent); // unverändert!

        // 5. Wiederholungs-Timer (30 Min auf Admin-Loc1-Pushover):
        // Nach 15 Min -> noch nicht fällig
        $remEarly = $dispatcher->dispatchRemindersForDevice($dev1, $tDay->modify('+15 minutes'));
        self::assertSame(0, $remEarly->sentCount);

        // Nach 30 Min -> Erinnerung wird exakt 1x gesendet
        $remDue = $dispatcher->dispatchRemindersForDevice($dev1, $tDay->modify('+30 minutes'));
        self::assertSame(1, $remDue->sentCount);
        self::assertCount(2, $pushover->sent);
        self::assertSame(NotificationEventType::Reminder, $pushover->sent[1]['message']->eventType);

        // Nach 45 Min (15 Min nach letzter Erinnerung) -> wieder übersprungen
        $remAfter = $dispatcher->dispatchRemindersForDevice($dev1, $tDay->modify('+45 minutes'));
        self::assertSame(0, $remAfter->sentCount);

        // 6. Quiet Hours (22:00–07:00 Europe/Vienna): um 23:30 CET (= 22:30 UTC) wird unterdrückt & protokolliert
        $admin->configureQuietHours(true, '22:00', '07:00', 'Europe/Vienna', $tDay);
        $em->flush();

        $tNight = new DateTimeImmutable('2026-12-08 22:30:00', new DateTimeZone('UTC')); // 23:30 CET
        $quietRes = $dispatcher->dispatchDeviceEvent($dev2, NotificationEventType::Down, 'Nachtausfall', [], $tNight);
        self::assertSame(0, $quietRes->sentCount);
        self::assertSame(1, $quietRes->suppressedQuietCount);

        $suppressedLogs = (int) $connection->fetchOne("SELECT COUNT(*) FROM notification_logs WHERE status = 'suppressed_quiet'");
        self::assertSame(1, $suppressedLogs);

        // Interaktiver Test-Versand umgeht Quiet Hours absichtlich!
        $testLog = $dispatcher->sendTestNotification($admin, $adminLoc1Channel, '127.0.0.1', $tNight);
        self::assertSame(NotificationDeliveryStatus::Sent, $testLog->getStatus());
        self::assertSame(NotificationEventType::Test, $testLog->getEventType());

        // Fremder Benutzer darf keinen Test für fremden Kanal senden (ASVS V8.2.2)
        try {
            $dispatcher->sendTestNotification($viewer, $adminLoc1Channel, '198.51.100.10', $tNight);
            self::fail('Viewer hätte keinen fremden Kanal testen dürfen.');
        } catch (AuthorizationException) {
            // Erwartet
        }
    }

    public function testPushFailureTriggersAutomaticEmailFallbackIngestionListenerAndQuota(): void
    {
        [$container, $em, $connection, $admin, , , , $dev1] = $this->bootstrap();

        $pushover = new FakeNotificationChannelAdapter(NotificationChannelType::Pushover);
        $pushover->failWithMessage = 'Pushover API HTTP 503 Service Unavailable';
        $email = new FakeNotificationChannelAdapter(NotificationChannelType::Email, fallbackCapable: true);

        /** @var NotificationChannelRegistry $registry */
        $registry = $container->get(NotificationChannelRegistry::class);
        $registry->register($pushover);
        $registry->register($email);

        /** @var NotificationChannelService $channelService */
        $channelService = $container->get(NotificationChannelService::class);
        /** @var HeartbeatIngestionService $ingestion */
        $ingestion = $container->get(HeartbeatIngestionService::class);
        /** @var NotificationDispatcher $dispatcher */
        $dispatcher = $container->get(NotificationDispatcher::class);

        $t0 = new DateTimeImmutable('2026-12-08 12:00:00', new DateTimeZone('UTC'));

        // Pushover-Kanal (aktiv, 30 Min Wiederholung) + dedizierter E-Mail-Fallback-Kanal (nur Fallback!)
        $pushChannel = $channelService->create($admin, new NotificationChannelInput(
            type: NotificationChannelType::Pushover,
            label: 'Mein Pushover',
            config: ['user_key' => 'u1', 'api_token' => 't1'],
            repeatIntervalMinutes: 30,
        ), '127.0.0.1', $t0);

        $fallbackEmailChannel = $channelService->create($admin, new NotificationChannelInput(
            type: NotificationChannelType::Email,
            label: 'Notfall-E-Mail',
            config: ['to' => 'notfall@example.test'],
            isFallbackEmail: true,
            notifyOnDown: false,
            notifyOnWarning: false,
            notifyOnUp: false,
        ), '127.0.0.1', $t0);

        // 1. Eingehender FAIL-Ping über HeartbeatIngestionService löst automatisch NotificationDispatcher aus:
        //    Pushover schlägt fehl -> automatischer E-Mail-Fallback an `notfall@example.test`!
        $ingestion->ingest($dev1, new HeartbeatPayload(
            adapter: HeartbeatAdapterType::Healthchecks,
            signal: PingSignalType::Fail,
            rawBody: 'RAID degraded',
            receivedAt: $t0,
        ));

        self::assertCount(1, $email->sent);
        self::assertSame('notfall@example.test', $email->sent[0]['config']['to']);
        self::assertStringContainsString('[E-Mail-Fallback]', $email->sent[0]['message']->title);

        $statuses = $connection->fetchFirstColumn('SELECT status FROM notification_logs ORDER BY id ASC');
        self::assertSame(['failed', 'fallback_sent'], $statuses);
        self::assertStringContainsString('503', (string) $pushChannel->getLastError());

        // Kein Alert-Storm nach 5 Minuten bei weiterhin fehlerhaftem Pushover (30-Min-Intervall greift!)
        $noStorm = $dispatcher->dispatchRemindersForDevice($dev1, $t0->modify('+5 minutes'));
        self::assertSame(0, $noStorm->failedCount);
        self::assertSame(0, $noStorm->fallbackSentCount);

        // 2. Fallback auf Konto-E-Mail, wenn KEIN dedizierter Fallback-Kanal existiert
        $channelService->delete($admin, (int) $fallbackEmailChannel->getId(), '127.0.0.1', $t0->modify('+1 minute'));

        // Recovery-Ping (DOWN -> UP): Pushover scheitert wieder -> Fallback direkt an `$admin->getEmail()`!
        $ingestion->ingest($dev1, new HeartbeatPayload(
            adapter: HeartbeatAdapterType::Healthchecks,
            signal: PingSignalType::Success,
            receivedAt: $t0->modify('+2 minutes'),
        ));

        self::assertCount(2, $email->sent);
        self::assertSame('admin@example.test', $email->sent[1]['config']['to']);
        self::assertSame(NotificationEventType::Up, $email->sent[1]['message']->eventType);

        // 3. Quota-Limit: max. 20 Kanäle pro Benutzer (ASVS V2.3.2; 1 Kanal existiert bereits -> +19 ok, 21. abgelehnt)
        for ($i = 2; $i <= NotificationChannelService::MAX_CHANNELS_PER_USER; $i++) {
            $channelService->create($admin, new NotificationChannelInput(
                type: NotificationChannelType::Email,
                label: 'Kanal ' . $i,
                config: ['to' => 'c' . $i . '@example.test'],
                isEnabled: false,
            ), '127.0.0.1', $t0);
        }

        try {
            $channelService->create($admin, new NotificationChannelInput(
                type: NotificationChannelType::Email,
                label: 'Kanal 21',
                config: ['to' => 'c21@example.test'],
            ), '127.0.0.1', $t0);
            self::fail('21. Kanal hätte wegen Quota-Limit (ASVS V2.3.2) abgelehnt werden müssen.');
        } catch (NotificationChannelValidationException $e) {
            self::assertStringContainsString('maximal 20', $e->getMessage());
        }
    }

    /**
     * @return array{
     *     0: \Psr\Container\ContainerInterface,
     *     1: EntityManagerInterface,
     *     2: Connection,
     *     3: User,
     *     4: User,
     *     5: Location,
     *     6: Location,
     *     7: Device,
     *     8: Device
     * }
     */
    private function bootstrap(): array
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

        /** @var PasswordService $passwordService */
        $passwordService = $container->get(PasswordService::class);
        /** @var LocationService $locationService */
        $locationService = $container->get(LocationService::class);
        /** @var DeviceService $deviceService */
        $deviceService = $container->get(DeviceService::class);

        $t0 = new DateTimeImmutable('2026-12-08 11:00:00', new DateTimeZone('UTC'));
        $admin = new User('admin', 'admin@example.test', $passwordService->hash('AdminSecurePass#2026'), UserRole::Admin, $t0);
        $admin->setMustSetupMfa(false, $t0);
        $viewer = new User('viewer', 'viewer@example.test', $passwordService->hash('ViewerSecurePass#2026'), UserRole::Viewer, $t0);
        $viewer->setMustSetupMfa(false, $t0);
        $em->persist($admin);
        $em->persist($viewer);
        $em->flush();

        $loc1 = $locationService->create($admin, 'Wien', '127.0.0.1', $t0);
        $loc2 = $locationService->create($admin, 'Graz', '127.0.0.1', $t0);
        $loc1Id = $loc1->getId();
        $loc2Id = $loc2->getId();
        self::assertNotNull($loc1Id);
        self::assertNotNull($loc2Id);

        // Viewer sieht NUR Standort 1
        $viewer->assignLocation($loc1);
        $em->flush();

        $dev1 = $deviceService->create($admin, new DeviceInput($loc1Id, 'Wien NAS'), '127.0.0.1', $t0);
        $dev2 = $deviceService->create($admin, new DeviceInput($loc2Id, 'Graz Server'), '127.0.0.1', $t0);

        return [$container, $em, $connection, $admin, $viewer, $loc1, $loc2, $dev1, $dev2];
    }
}
