<?php

declare(strict_types=1);

namespace App\Tests\Integration\Persistence;

use App\Domain\Entity\AppSetting;
use App\Domain\Entity\AuditLog;
use App\Domain\Entity\ComponentUpdate;
use App\Domain\Entity\CronLock;
use App\Domain\Entity\Device;
use App\Domain\Entity\DeviceMetric;
use App\Domain\Entity\Location;
use App\Domain\Entity\MetricRule;
use App\Domain\Entity\NotificationChannel;
use App\Domain\Entity\NotificationLog;
use App\Domain\Entity\Ping;
use App\Domain\Entity\RateLimit;
use App\Domain\Entity\User;
use App\Domain\Entity\UserPasskey;
use App\Domain\Entity\UserRecoveryCode;
use App\Domain\Entity\UserSession;
use App\Domain\Enum\AlertSeverity;
use App\Domain\Enum\AuditSeverity;
use App\Domain\Enum\ComponentType;
use App\Domain\Enum\ComponentUpdateSeverity;
use App\Domain\Enum\ComponentUpdateType;
use App\Domain\Enum\DeviceStatus;
use App\Domain\Enum\HeartbeatAdapterType;
use App\Domain\Enum\MetricOperator;
use App\Domain\Enum\NotificationChannelType;
use App\Domain\Enum\NotificationDeliveryStatus;
use App\Domain\Enum\NotificationEventType;
use App\Domain\Enum\PingSignalType;
use App\Domain\Enum\ScheduleType;
use App\Domain\Enum\UserRole;
use App\Infrastructure\Persistence\MigrationRunnerFactory;
use App\Tests\Support\TestDatabaseFactory;
use DateTimeImmutable;
use DateTimeZone;
use Doctrine\DBAL\Exception\UniqueConstraintViolationException;
use Doctrine\ORM\Tools\SchemaValidator;
use PHPUnit\Framework\TestCase;
use RuntimeException;

/**
 * Deterministische Schema-, Migrations-, Foreign-Key- und Transaktions-Tests auf SQLite In-Memory (T1.3).
 *
 * Verifiziert OWASP ASVS 5.0.0 V1.2.4, V2.3.3 und V15.3.5.
 */
final class SchemaAndMigrationTest extends TestCase
{
    /**
     * Alle 17 fachlichen Tabellen gemäß ADR-06 / ADR-14 Abschnitt 4.
     *
     * @var list<string>
     */
    private const array EXPECTED_TABLES = [
        'app_settings',
        'audit_logs',
        'cloud_backup_targets',
        'component_updates',
        'cron_locks',
        'device_metrics',
        'devices',
        'locations',
        'metric_rules',
        'notification_channels',
        'notification_logs',
        'pings',
        'rate_limits',
        'user_locations',
        'user_passkeys',
        'user_recovery_codes',
        'user_sessions',
        'users',
    ];

    public function testDoctrineMappingAndMigrationSchemaAreFullyInSync(): void
    {
        $em = TestDatabaseFactory::createMigratedEntityManager(runMigrations: true);
        $validator = new SchemaValidator($em);

        // 1. Alle 15 Entities + ManyToMany-Join-Tabelle müssen valide gemappt sein.
        $mappingErrors = $validator->validateMapping();
        self::assertSame([], $mappingErrors, 'Doctrine-Entity-Mapping enthält Fehler: ' . json_encode($mappingErrors));

        // 2. Alle 16 erwarteten Tabellen müssen nach der Migration existieren.
        $schemaManager = $em->getConnection()->createSchemaManager();
        $actualTables = array_values(array_filter(
            $schemaManager->listTableNames(),
            static fn (string $table): bool => $table !== 'doctrine_migration_versions' && !str_starts_with($table, 'sqlite_'),
        ));
        sort($actualTables);

        self::assertSame(self::EXPECTED_TABLES, $actualTables);

        // 3. Migriertes Schema muss 100 % synchron zu den ORM-Metadaten sein (0 Drift).
        self::assertTrue(
            $validator->schemaInSyncWithMetadata(),
            'Das migrierte Datenbankschema weicht von den Doctrine-Entity-Metadaten ab.',
        );
    }

    public function testMigrationDownAndUpCycleIsCleanlyReversible(): void
    {
        $config = TestDatabaseFactory::createTestConfig();
        $migrationsPath = $config->rootPath . '/migrations';
        $em = TestDatabaseFactory::createMigratedEntityManager(runMigrations: true);

        // Rollback auf "first" (alle 16 Tabellen entfernen)
        MigrationRunnerFactory::migrate($em, $migrationsPath, 'first');

        $schemaManager = $em->getConnection()->createSchemaManager();
        $remaining = array_values(array_filter(
            $schemaManager->listTableNames(),
            static fn (string $table): bool => $table !== 'doctrine_migration_versions' && !str_starts_with($table, 'sqlite_'),
        ));
        self::assertSame([], $remaining);

        // Erneutes Hochmigrieren auf "latest" muss fehlerfrei funktionieren
        MigrationRunnerFactory::migrate($em, $migrationsPath, 'latest');
        $validator = new SchemaValidator($em);
        self::assertTrue($validator->schemaInSyncWithMetadata());
    }

    public function testMigrationsAreNonTransactionalForMysqlImplicitCommitCompatibility(): void
    {
        $config = TestDatabaseFactory::createTestConfig();
        $migrationsPath = $config->rootPath . '/migrations';
        $em = TestDatabaseFactory::createMigratedEntityManager(runMigrations: false);

        $dependencyFactory = MigrationRunnerFactory::createDependencyFactory($em, $migrationsPath);
        $migrationConfig = $dependencyFactory->getConfiguration();

        self::assertFalse(
            $migrationConfig->isAllOrNothing(),
            'all_or_nothing muss für MySQL/MariaDB-DDL-Kompatibilität deaktiviert sein (B-003).',
        );
        self::assertFalse(
            $migrationConfig->isTransactional(),
            'transactional muss für MySQL/MariaDB-DDL-Kompatibilität deaktiviert sein (B-003).',
        );

        $availableMigrations = $dependencyFactory->getMigrationRepository()->getMigrations()->getItems();
        self::assertNotEmpty($availableMigrations);

        foreach ($availableMigrations as $availableMigration) {
            self::assertFalse(
                $availableMigration->getMigration()->isTransactional(),
                sprintf(
                    'DDL-Migration %s muss isTransactional() === false zurückgeben (MySQL impliziter Commit).',
                    (string) $availableMigration->getVersion(),
                ),
            );
        }

        MigrationRunnerFactory::migrate($em, $migrationsPath, 'latest');

        self::assertSame(
            0,
            $em->getConnection()->getTransactionNestingLevel(),
            'Nach MigrationRunnerFactory::migrate() darf kein offenes DBAL-Transaction-Nesting verbleiben.',
        );
    }

    public function testFullSixteenTablePersistenceRoundtripAndForeignKeyCascades(): void
    {
        $em = TestDatabaseFactory::createMigratedEntityManager(runMigrations: true);
        $now = new DateTimeImmutable('2026-12-07 19:00:00', new DateTimeZone('UTC'));

        /** @var array{userId: int, locationId: int, deviceId: int, notificationLogId: int, auditLogId: int} $ids */
        $ids = $em->wrapInTransaction(static function () use ($em, $now): array {
            // 1. app_settings
            $setting = new AppSetting('site.name', 'Mein Monitoring', false, $now);
            $em->persist($setting);

            // 6. locations
            $location = new Location('Zuhause', str_repeat('a', 32), $now);
            $em->persist($location);

            // 2. users + 7. user_locations
            $user = new User('admin', 'admin@example.test', '$argon2id$dummyhash', UserRole::Admin, $now);
            $user->assignLocation($location);
            $user->configureQuietHours(true, '22:00', '07:00', 'Europe/Vienna', $now);
            $em->persist($user);

            // 3. user_recovery_codes
            $recovery = new UserRecoveryCode($user, '$argon2id$recoveryhash', $now);
            $em->persist($recovery);

            // 4. user_passkeys
            $passkey = new UserPasskey($user, 'cred-id-1', '{"publicKeyCredentialId":"cred-id-1"}', 'YubiKey 5', 1, $now);
            $em->persist($passkey);

            // 5. user_sessions
            $session = new UserSession(
                str_repeat('b', 64),
                $user,
                str_repeat('c', 64),
                'Mozilla/5.0',
                str_repeat('d', 64),
                $now->modify('+12 hours'),
                $now,
            );
            $em->persist($session);

            // 8. devices
            $device = new Device(
                $location,
                'Home Assistant',
                'home-assistant',
                '550e8400-e29b-41d4-a716-446655440000',
                str_repeat('e', 32),
                $now,
            );
            $device->setPlacement('Wohnzimmer', $now);
            $device->configureCronSchedule('*/5 * * * *', 'Europe/Vienna', 120, $now);
            $device->updateStatus(DeviceStatus::Up, $now);
            $em->persist($device);

            // 9. metric_rules
            $rule = new MetricRule($device, 'disk_percent', MetricOperator::GreaterThan, '90', AlertSeverity::Warning, true, 'Platte voll');
            $em->persist($rule);

            // 10. pings
            $ping = new Ping(
                $device,
                HeartbeatAdapterType::CustomApi,
                PingSignalType::Success,
                0,
                420,
                '192.0.2.10',
                'curl/8.0',
                'Backup OK',
                '{"disk_percent":52.5}',
                'run-001',
                $now,
            );
            $em->persist($ping);

            // 11. device_metrics
            $metric = new DeviceMetric($device, $ping, 'disk_percent', 52.5, null, '%', $now);
            $em->persist($metric);

            // 12. notification_channels
            $channel = new NotificationChannel($user, NotificationChannelType::Pushover, 'Handy', 'v1:encrypted', $now);
            $em->persist($channel);

            // 13. notification_logs
            $notifLog = new NotificationLog($channel, $device, NotificationEventType::Down, NotificationDeliveryStatus::Sent, null, $now);
            $em->persist($notifLog);

            // 14. rate_limits
            $rateLimit = new RateLimit('login_ip:abc', 2, $now, null);
            $em->persist($rateLimit);

            // 15. cron_locks
            $cronLock = new CronLock('main_cron');
            $cronLock->recordRun($now, 'ok', 145, '{"checked":1}');
            $em->persist($cronLock);

            // 16. audit_logs
            $auditLog = new AuditLog('auth.login.success', AuditSeverity::Info, null, '192.0.2.10', 'user', '1', '{"mfa":"passkey"}', $now);
            $em->persist($auditLog);

            // 17. component_updates (ADR-14)
            $componentUpdate = new ComponentUpdate(
                componentType: ComponentType::Composer,
                componentName: 'slim/slim',
                installedVersion: '4.16.1',
                latestVersion: '4.17.0',
                updateType: ComponentUpdateType::Minor,
                severity: ComponentUpdateSeverity::Info,
                now: $now,
            );
            $em->persist($componentUpdate);

            $em->flush();

            return [
                'userId' => (int) $user->getId(),
                'locationId' => (int) $location->getId(),
                'deviceId' => (int) $device->getId(),
                'notificationLogId' => (int) $notifLog->getId(),
                'auditLogId' => (int) $auditLog->getId(),
            ];
        });

        $em->clear();

        // Strikte Typen & Enums nach frischem DB-Ladevorgang prüfen (ASVS V15.3.5)
        $reloadedUser = $em->find(User::class, $ids['userId']);
        self::assertInstanceOf(User::class, $reloadedUser);
        self::assertSame(UserRole::Admin, $reloadedUser->getRole());
        self::assertCount(1, $reloadedUser->getLocations());

        $reloadedDevice = $em->find(Device::class, $ids['deviceId']);
        self::assertInstanceOf(Device::class, $reloadedDevice);
        self::assertSame(ScheduleType::Cron, $reloadedDevice->getScheduleType());
        self::assertSame(DeviceStatus::Up, $reloadedDevice->getStatus());
        self::assertSame('Wohnzimmer', $reloadedDevice->getPlacement());

        // Foreign-Key-Kaskade testen: Standort löschen -> Device, Ping, Metric, MetricRule weg;
        // NotificationLog bleibt erhalten mit device = null (ON DELETE SET NULL)!
        $locationToDelete = $em->find(Location::class, $ids['locationId']);
        self::assertInstanceOf(Location::class, $locationToDelete);
        $em->remove($locationToDelete);
        $em->flush();
        $em->clear();

        self::assertNull($em->find(Device::class, $ids['deviceId']));
        self::assertSame(0, (int) $em->getConnection()->fetchOne('SELECT COUNT(*) FROM pings'));
        self::assertSame(0, (int) $em->getConnection()->fetchOne('SELECT COUNT(*) FROM device_metrics'));
        self::assertSame(0, (int) $em->getConnection()->fetchOne('SELECT COUNT(*) FROM metric_rules'));
        self::assertSame(0, (int) $em->getConnection()->fetchOne('SELECT COUNT(*) FROM user_locations'));

        $reloadedNotifLog = $em->find(NotificationLog::class, $ids['notificationLogId']);
        self::assertInstanceOf(NotificationLog::class, $reloadedNotifLog);
        self::assertNull($reloadedNotifLog->getDevice());

        // Audit-Log bleibt unverändert erhalten
        self::assertInstanceOf(AuditLog::class, $em->find(AuditLog::class, $ids['auditLogId']));
    }

    public function testTransactionRollbackRevertsPartialWritesOnException(): void
    {
        $em = TestDatabaseFactory::createMigratedEntityManager(runMigrations: true);

        try {
            $em->wrapInTransaction(static function () use ($em): void {
                $em->persist(new AppSetting('rollback.test', 'soll-nicht-existieren'));
                $em->flush();

                throw new RuntimeException('Simulierter Abbruch innerhalb der Transaktion.');
            });
        } catch (RuntimeException $exception) {
            self::assertSame('Simulierter Abbruch innerhalb der Transaktion.', $exception->getMessage());
        }

        $em->clear();
        self::assertNull($em->find(AppSetting::class, 'rollback.test'));
    }

    public function testUniqueConstraintPreventsDuplicateDeviceSlugPerLocation(): void
    {
        $em = TestDatabaseFactory::createMigratedEntityManager(runMigrations: true);

        $location = new Location('Serverraum', str_repeat('1', 32));
        $em->persist($location);
        $em->persist(new Device($location, 'NAS 1', 'nas-backup', '11111111-1111-4111-8111-111111111111', str_repeat('2', 32)));
        $em->flush();

        $em->persist(new Device($location, 'NAS 2', 'nas-backup', '22222222-2222-4222-8222-222222222222', str_repeat('3', 32)));

        $this->expectException(UniqueConstraintViolationException::class);
        $em->flush();
    }
}
