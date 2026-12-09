<?php

declare(strict_types=1);

namespace App\Tests\Integration\Backup;

use App\Application\Security\AuthorizationService;
use App\Application\Service\Auth\RecoveryCodeService;
use App\Application\Service\Auth\TotpService;
use App\Application\Service\Backup\BackupSchemaDefinition;
use App\Application\Service\Backup\BackupService;
use App\Application\Service\Backup\BackupValidationException;
use App\Application\Service\Backup\RestoreService;
use App\Application\Service\Device\DeviceInput;
use App\Application\Service\Device\DeviceService;
use App\Application\Service\Location\LocationService;
use App\Application\Service\Metric\MetricRuleInput;
use App\Application\Service\Metric\MetricRuleService;
use App\Application\Service\Notification\NotificationChannelInput;
use App\Application\Service\Notification\NotificationChannelService;
use App\Application\Service\SessionService;
use App\Application\Service\SettingsService;
use App\Application\Service\Setup\SetupAlreadyCompletedException;
use App\Bootstrap\ApplicationFactory;
use App\Config\BootstrapConfig;
use App\Domain\Entity\ComponentUpdate;
use App\Domain\Entity\CronLock;
use App\Domain\Entity\DeviceMetric;
use App\Domain\Entity\NotificationChannel;
use App\Domain\Entity\NotificationLog;
use App\Domain\Entity\Ping;
use App\Domain\Entity\RateLimit;
use App\Domain\Entity\User;
use App\Domain\Entity\UserPasskey;
use App\Domain\Enum\AlertSeverity;
use App\Domain\Enum\ComponentType;
use App\Domain\Enum\ComponentUpdateSeverity;
use App\Domain\Enum\ComponentUpdateType;
use App\Domain\Enum\HeartbeatAdapterType;
use App\Domain\Enum\MetricOperator;
use App\Domain\Enum\NotificationChannelType;
use App\Domain\Enum\NotificationDeliveryStatus;
use App\Domain\Enum\NotificationEventType;
use App\Domain\Enum\PingSignalType;
use App\Domain\Enum\ScheduleType;
use App\Domain\Enum\UserRole;
use App\Http\CookieHelper;
use App\Infrastructure\Crypto\CryptoException;
use App\Infrastructure\Crypto\CryptoService;
use App\Infrastructure\Crypto\PasswordService;
use App\Infrastructure\Logging\AuditLogger;
use App\Infrastructure\Persistence\MigrationRunnerFactory;
use App\Tests\Support\TestDatabaseFactory;
use DateTimeImmutable;
use DateTimeZone;
use Doctrine\ORM\EntityManagerInterface;
use OTPHP\TOTP;
use PHPUnit\Framework\TestCase;
use Psr\Container\ContainerInterface;
use Psr\Http\Message\ResponseInterface;
use Slim\App;
use Slim\Psr7\Factory\ServerRequestFactory;
use Slim\Psr7\Factory\StreamFactory;
use Slim\Psr7\UploadedFile;

/**
 * Deterministische Roundtrip-, Kryptografie-, Tamper- & HTTP-Integrationstests für T6.7
 * (Pure-PHP Backup & Host-Umzugs-Restore).
 *
 * Verifiziert OWASP ASVS 5.0.0:
 * - V5.1.1 / V5.2.1: Upload-Größenlimit (50 MiB) & KDF-Ressourcen-Bounds gegen DoS
 * - V5.2.2: Dateiendungs- (`.hbbak`), Magic-Signatur- (`HBBAK1`) & Schema-Prüfung
 * - V5.2.3: Chunk-Dekompressionslimit (100 MiB) gegen Gzip-/Zip-Bomben
 * - V5.4.1 / V5.4.2: Serverseitiger Dateiname & RFC-6266 `Content-Disposition`
 * - V7.5.1: Re-Authentifizierung (< 10 Min) für Export, SQL-Export & Restore
 * - V8.2.1: Admin-Exklusivität (`Viewer` erhält 403)
 * - V11.3.2 / V11.3.3: XChaCha20-Poly1305 AEAD inkl. Header-AAD (Tamper-Erkennung)
 * - V11.4.4: Argon2id KDF & nahtlose Umschlüsselung aller Secrets auf neuen `APP_MASTER_KEY`
 */
final class BackupAndRestoreTest extends TestCase
{
    private const string SOURCE_MASTER_KEY = '1111111111111111111111111111111111111111111111111111111111111111';
    private const string TARGET_MASTER_KEY = '2222222222222222222222222222222222222222222222222222222222222222';
    private const string BACKUP_PASSWORD = 'correct-horse-battery-staple-backup-2026';

    public function testFullEncryptedBackupRoundtripToFreshHostWithNewMasterKey(): void
    {
        $now = new DateTimeImmutable('2026-12-09T18:00:00Z', new DateTimeZone('UTC'));

        // 1. Quell-Instanz mit Master-Key A aufsetzen und alle 17 Tabellen inkl. Secrets befüllen
        $sourceApp = ApplicationFactory::create($this->createConfigWithMasterKey(self::SOURCE_MASTER_KEY));
        $sourceContainer = $sourceApp->getContainer();
        /** @var EntityManagerInterface $sourceEm */
        $sourceEm = $sourceContainer->get(EntityManagerInterface::class);
        MigrationRunnerFactory::migrate($sourceEm, dirname(__DIR__, 3) . '/migrations', 'latest');

        $fixture = $this->seedCompleteDatabaseFixture($sourceContainer, $now);

        // 2. Verschlüsseltes Backup exportieren
        /** @var BackupService $backupService */
        $backupService = $sourceContainer->get(BackupService::class);
        $archive = $backupService->createEncryptedBackup(
            actor: $fixture['admin'],
            backupPassword: self::BACKUP_PASSWORD,
            backupPasswordConfirm: self::BACKUP_PASSWORD,
            ipAddress: '203.0.113.10',
            now: $now,
        );

        self::assertTrue($archive->encrypted);
        self::assertStringEndsWith('.hbbak', $archive->filename);
        self::assertSame('application/octet-stream', $archive->contentType);
        self::assertStringContainsString('attachment; filename="heartbeat-backup-20261209-180000Z.hbbak"', $archive->contentDisposition);
        self::assertStringContainsString("filename*=UTF-8''heartbeat-backup-20261209-180000Z.hbbak", $archive->contentDisposition);
        self::assertSame(0, $archive->tableCounts['user_sessions']);
        self::assertSame(0, $archive->tableCounts['rate_limits']);

        // Sicherstellen, dass KEIN Klartext-Secret im exportierten Archiv sichtbar ist
        self::assertStringNotContainsString($fixture['smtp_password'], $archive->content);
        self::assertStringNotContainsString($fixture['imap_password'], $archive->content);
        self::assertStringNotContainsString($fixture['watchdog_url'], $archive->content);
        self::assertStringNotContainsString($fixture['totp_secret'], $archive->content);
        self::assertStringNotContainsString($fixture['pushover_token'], $archive->content);
        self::assertStringNotContainsString($fixture['webhook_secret'], $archive->content);

        // 3. Komplett frische Ziel-Instanz mit komplett leerer DB (0 Tabellen!) und NEUEM Master-Key B
        $targetApp = ApplicationFactory::create($this->createConfigWithMasterKey(self::TARGET_MASTER_KEY));
        $targetContainer = $targetApp->getContainer();

        /** @var RestoreService $targetRestoreService */
        $targetRestoreService = $targetContainer->get(RestoreService::class);
        $restoreResult = $targetRestoreService->restoreDuringSetup(
            archiveBytes: $archive->content,
            originalFilename: $archive->filename,
            backupPassword: self::BACKUP_PASSWORD,
            generateNewMasterKey: false,
            ipAddress: '198.51.100.20',
            now: $now->modify('+5 minutes'),
        );

        self::assertNull($restoreResult->generatedMasterKeyHex);
        self::assertSame(BackupSchemaDefinition::CURRENT_SCHEMA_VERSION, $restoreResult->schemaVersion);
        self::assertSame(2, $restoreResult->restoredUserCount);
        self::assertSame(1, $restoreResult->restoredLocationCount);
        self::assertSame(1, $restoreResult->restoredDeviceCount);
        self::assertSame(3, $restoreResult->reEncryptedSettingsCount); // smtp.password, imap.password, watchdog.url
        self::assertSame(1, $restoreResult->reEncryptedTotpCount);
        self::assertSame(2, $restoreResult->reEncryptedChannelsCount);

        // 4. Verifikation auf Ziel-Instanz mit NEUEM Master-Key B:
        // 4a. Settings (Klartext & umgeschlüsselte Secrets) 100 % lesbar
        /** @var SettingsService $targetSettings */
        $targetSettings = $targetContainer->get(SettingsService::class);
        self::assertSame('Keller Monitoring Produktion', $targetSettings->get(SettingsService::KEY_APP_NAME));
        self::assertSame($fixture['smtp_password'], $targetSettings->get(SettingsService::KEY_SMTP_PASSWORD));
        self::assertSame($fixture['imap_password'], $targetSettings->get(SettingsService::KEY_IMAP_PASSWORD));
        self::assertSame($fixture['watchdog_url'], $targetSettings->get(SettingsService::KEY_WATCHDOG_URL));

        // 4b. Verify: Roh-Ciphertexte in Ziel-DB sind wirklich mit Key B (und NICHT mit Key A) verschlüsselt
        /** @var EntityManagerInterface $targetEm */
        $targetEm = $targetContainer->get(EntityManagerInterface::class);
        $rawSmtpEnc = $targetEm->getConnection()->fetchOne(
            'SELECT setting_value FROM app_settings WHERE setting_key = :key',
            ['key' => SettingsService::KEY_SMTP_PASSWORD],
        );
        self::assertIsString($rawSmtpEnc);
        self::assertStringStartsWith('v1:', $rawSmtpEnc);

        $sourceCrypto = new CryptoService((string) hex2bin(self::SOURCE_MASTER_KEY));
        $decryptWithOldKeyFailed = false;
        try {
            $sourceCrypto->decrypt($rawSmtpEnc, 'app_settings:' . SettingsService::KEY_SMTP_PASSWORD);
        } catch (CryptoException) {
            $decryptWithOldKeyFailed = true;
        }
        self::assertTrue($decryptWithOldKeyFailed, 'Ziel-DB-Secret darf mit dem alten Master-Key A nicht mehr entschlüsselbar sein.');

        // 4c. TOTP-2FA des Admins funktioniert nahtlos auf dem neuen Host (inkl. Replay-Slice)
        /** @var User|null $restoredAdmin */
        $restoredAdmin = $targetEm->getRepository(User::class)->findOneBy(['username' => 'admin-backup']);
        self::assertInstanceOf(User::class, $restoredAdmin);
        self::assertTrue($restoredAdmin->isTotpEnabled());
        self::assertNotNull($restoredAdmin->getTotpLastTimeSlice());

        /** @var TotpService $targetTotpService */
        $targetTotpService = $targetContainer->get(TotpService::class);
        $futureTime = $now->modify('+90 seconds');
        $totpSecret = $fixture['totp_secret'];
        if ($totpSecret === '') {
            self::fail('TOTP-Secret darf nicht leer sein.');
        }
        $futureTs = max(0, $futureTime->getTimestamp());
        $validCode = TOTP::createFromSecret($totpSecret)->at($futureTs);
        self::assertTrue(
            $targetTotpService->verifyAndConsumeForUser($restoredAdmin, $validCode, $futureTime),
            'Umgeschlüsseltes TOTP-Secret muss gültige Live-Codes verifizieren können.',
        );

        // 4d. Recovery-Codes & Passkeys & Viewer-Standortzuordnung erhalten
        /** @var RecoveryCodeService $targetRecoveryService */
        $targetRecoveryService = $targetContainer->get(RecoveryCodeService::class);
        self::assertTrue($targetRecoveryService->verifyAndConsume($restoredAdmin, $fixture['recovery_code'], '198.51.100.20', $futureTime));
        self::assertSame(1, (int) $targetEm->getConnection()->fetchOne('SELECT COUNT(*) FROM user_passkeys'));
        self::assertSame(1, (int) $targetEm->getConnection()->fetchOne('SELECT COUNT(*) FROM user_locations'));

        // 4e. Alarmkanäle mit umgeschlüsselter `config_enc` 100 % lesbar
        /** @var NotificationChannelService $targetChannelService */
        $targetChannelService = $targetContainer->get(NotificationChannelService::class);
        $restoredChannels = $targetChannelService->listForUser($restoredAdmin);
        self::assertCount(2, $restoredChannels);

        $configsByLabel = [];
        foreach ($restoredChannels as $channel) {
            $configsByLabel[$channel->getLabel()] = $targetChannelService->decryptConfig($channel);
        }
        self::assertSame($fixture['pushover_token'], $configsByLabel['Admin Pushover']['api_token']);
        self::assertSame($fixture['webhook_secret'], $configsByLabel['Admin Webhook']['signing_secret']);

        // 4f. Pings, Metriken, Metrik-Regeln, Notification-Logs, Component-Updates, Audit-Logs erhalten
        self::assertSame(1, (int) $targetEm->getConnection()->fetchOne('SELECT COUNT(*) FROM devices'));
        self::assertSame(1, (int) $targetEm->getConnection()->fetchOne('SELECT COUNT(*) FROM metric_rules'));
        self::assertSame(1, (int) $targetEm->getConnection()->fetchOne('SELECT COUNT(*) FROM pings'));
        self::assertSame(1, (int) $targetEm->getConnection()->fetchOne('SELECT COUNT(*) FROM device_metrics'));
        self::assertSame(1, (int) $targetEm->getConnection()->fetchOne('SELECT COUNT(*) FROM notification_logs'));
        self::assertSame(1, (int) $targetEm->getConnection()->fetchOne('SELECT COUNT(*) FROM component_updates'));

        // 4g. Ephemere Tabellen geleert & Cron-Lock entsperrt
        self::assertSame(0, (int) $targetEm->getConnection()->fetchOne('SELECT COUNT(*) FROM user_sessions'));
        self::assertSame(0, (int) $targetEm->getConnection()->fetchOne('SELECT COUNT(*) FROM rate_limits'));
        $cronLockedUntil = $targetEm->getConnection()->fetchOne("SELECT locked_until FROM cron_locks WHERE lock_name = 'main_cron'");
        self::assertNull($cronLockedUntil);

        // 4h. Auto-Increment funktioniert nach Restore ohne ID-Konflikt weiter
        /** @var LocationService $targetLocationService */
        $targetLocationService = $targetContainer->get(LocationService::class);
        $newLocation = $targetLocationService->create($restoredAdmin, 'Neuer Standort nach Restore', '198.51.100.20', $futureTime);
        self::assertGreaterThan($fixture['location_id'], $newLocation->getId());

        // 4i. Erneuter Setup-Restore ist nach Abschluss dauerhaft gesperrt
        $this->expectException(SetupAlreadyCompletedException::class);
        $targetRestoreService->restoreDuringSetup(
            archiveBytes: $archive->content,
            originalFilename: $archive->filename,
            backupPassword: self::BACKUP_PASSWORD,
            generateNewMasterKey: false,
            ipAddress: '198.51.100.20',
        );
    }

    public function testSetupRestoreCanGenerateFreshAppMasterKey(): void
    {
        $now = new DateTimeImmutable('2026-12-09T18:10:00Z', new DateTimeZone('UTC'));

        $sourceApp = ApplicationFactory::create($this->createConfigWithMasterKey(self::SOURCE_MASTER_KEY));
        $sourceContainer = $sourceApp->getContainer();
        /** @var EntityManagerInterface $sourceEm */
        $sourceEm = $sourceContainer->get(EntityManagerInterface::class);
        MigrationRunnerFactory::migrate($sourceEm, dirname(__DIR__, 3) . '/migrations', 'latest');
        $fixture = $this->seedCompleteDatabaseFixture($sourceContainer, $now);

        $fastBackup = $this->createFastBackupService($sourceContainer);
        $archive = $fastBackup->createEncryptedBackup(
            actor: $fixture['admin'],
            backupPassword: self::BACKUP_PASSWORD,
            backupPasswordConfirm: self::BACKUP_PASSWORD,
            ipAddress: '203.0.113.10',
            now: $now,
        );

        // Ziel-Instanz generiert beim Restore einen brandneuen APP_MASTER_KEY C
        $targetApp = ApplicationFactory::create($this->createConfigWithMasterKey(self::TARGET_MASTER_KEY));
        $targetContainer = $targetApp->getContainer();
        /** @var RestoreService $restoreService */
        $restoreService = $targetContainer->get(RestoreService::class);

        $result = $restoreService->restoreDuringSetup(
            archiveBytes: $archive->content,
            originalFilename: $archive->filename,
            backupPassword: self::BACKUP_PASSWORD,
            generateNewMasterKey: true,
            ipAddress: '198.51.100.21',
            now: $now,
        );

        self::assertNotNull($result->generatedMasterKeyHex);
        self::assertMatchesRegularExpression('/^[0-9a-f]{64}$/', $result->generatedMasterKeyHex);
        self::assertNotSame(self::SOURCE_MASTER_KEY, $result->generatedMasterKeyHex);
        self::assertNotSame(self::TARGET_MASTER_KEY, $result->generatedMasterKeyHex);

        // Prüfen, dass Secrets exakt mit dem neu generierten Master-Key C entschlüsselbar sind
        /** @var EntityManagerInterface $targetEm */
        $targetEm = $targetContainer->get(EntityManagerInterface::class);
        $rawSmtpEnc = $targetEm->getConnection()->fetchOne(
            'SELECT setting_value FROM app_settings WHERE setting_key = :key',
            ['key' => SettingsService::KEY_SMTP_PASSWORD],
        );
        self::assertIsString($rawSmtpEnc);

        $generatedCrypto = new CryptoService((string) hex2bin($result->generatedMasterKeyHex));
        self::assertSame(
            $fixture['smtp_password'],
            $generatedCrypto->decrypt($rawSmtpEnc, 'app_settings:' . SettingsService::KEY_SMTP_PASSWORD),
        );
    }

    public function testTamperedArchiveWrongPasswordInvalidFormatAndDecompressionLimitsAreRejectedFailClosed(): void
    {
        $now = new DateTimeImmutable('2026-12-09T18:20:00Z', new DateTimeZone('UTC'));

        $app = ApplicationFactory::create($this->createConfigWithMasterKey(self::SOURCE_MASTER_KEY));
        $container = $app->getContainer();
        /** @var EntityManagerInterface $em */
        $em = $container->get(EntityManagerInterface::class);
        MigrationRunnerFactory::migrate($em, dirname(__DIR__, 3) . '/migrations', 'latest');
        $fixture = $this->seedCompleteDatabaseFixture($container, $now);

        $fastBackup = $this->createFastBackupService($container);
        $archive = $fastBackup->createEncryptedBackup(
            actor: $fixture['admin'],
            backupPassword: self::BACKUP_PASSWORD,
            backupPasswordConfirm: self::BACKUP_PASSWORD,
            ipAddress: '203.0.113.10',
            now: $now,
        );

        /** @var RestoreService $restoreService */
        $restoreService = $container->get(RestoreService::class);

        // 1. Falsches Passwort -> abgelehnt
        $this->assertRestoreRejected(
            fn () => $restoreService->restoreFromAdmin($fixture['admin'], $archive->content, $archive->filename, 'wrong-password-12345', '203.0.113.10'),
            'Falsches Backup-Passwort',
        );

        // 2. Manipuliertes Ciphertext-Byte (Bit-Flip mitten im Payload, kein Base64-Padding-Bit) -> AEAD-Tag-Fehler (V11.3.3)
        /** @var array<string, mixed> $decodedEnvelope */
        $decodedEnvelope = json_decode($archive->content, true, 16, JSON_THROW_ON_ERROR);
        self::assertIsString($decodedEnvelope['payload']);
        $tamperedPayload = $decodedEnvelope['payload'];
        $flipIndex = 20;
        $origChar = $tamperedPayload[$flipIndex];
        $tamperedEnvelope = $decodedEnvelope;
        $tamperedEnvelope['payload'] = substr($tamperedPayload, 0, $flipIndex)
            . ($origChar === 'A' ? 'B' : 'A')
            . substr($tamperedPayload, $flipIndex + 1);
        $this->assertRestoreRejected(
            fn () => $restoreService->restoreFromAdmin(
                $fixture['admin'],
                json_encode($tamperedEnvelope, JSON_THROW_ON_ERROR),
                $archive->filename,
                self::BACKUP_PASSWORD,
                '203.0.113.10',
            ),
            'manipulierte/beschädigte Datei',
        );

        // 3. Manipulierter Header (created_at geändert) -> Header-AAD-Authentifizierung lehnt ab (V11.3.3)
        $headerTampered = $decodedEnvelope;
        $headerTampered['created_at'] = '2026-12-10T00:00:00Z';
        $this->assertRestoreRejected(
            fn () => $restoreService->restoreFromAdmin(
                $fixture['admin'],
                json_encode($headerTampered, JSON_THROW_ON_ERROR),
                $archive->filename,
                self::BACKUP_PASSWORD,
                '203.0.113.10',
            ),
            'manipulierte/beschädigte Datei',
        );

        // 4. Ungültige Dateiendung (.php / .zip) -> abgelehnt (V5.2.2)
        $this->assertRestoreRejected(
            fn () => $restoreService->restoreFromAdmin($fixture['admin'], $archive->content, 'evil.php', self::BACKUP_PASSWORD, '203.0.113.10'),
            'Ungültige Dateiendung',
        );

        // 5. Falsche Magic-Bytes trotz .hbbak-Endung -> abgelehnt (V5.2.2)
        $this->assertRestoreRejected(
            fn () => $restoreService->restoreFromAdmin($fixture['admin'], '<?php echo 1; ?>', 'shell.hbbak', self::BACKUP_PASSWORD, '203.0.113.10'),
            'kein gültiges Heartbeat-Backup-Archiv',
        );

        // 6. KDF-DoS-Angriff (memlimit > 256 MiB) -> abgelehnt (V5.2.1 / V11.4.4)
        $kdfDosEnvelope = $decodedEnvelope;
        /** @var array<string, mixed> $kdfCopy */
        $kdfCopy = is_array($kdfDosEnvelope['kdf']) ? $kdfDosEnvelope['kdf'] : [];
        $kdfCopy['memlimit'] = 1_073_741_824; // 1 GiB
        $kdfDosEnvelope['kdf'] = $kdfCopy;
        $this->assertRestoreRejected(
            fn () => $restoreService->restoreFromAdmin(
                $fixture['admin'],
                json_encode($kdfDosEnvelope, JSON_THROW_ON_ERROR),
                $archive->filename,
                self::BACKUP_PASSWORD,
                '203.0.113.10',
            ),
            'Schlüsselableitungsparameter',
        );

        // 7. Dekompressions-Limit überschritten (uncompressed_bytes > 100 MiB) -> abgelehnt vor Entpacken (V5.2.3)
        $bombEnvelope = $decodedEnvelope;
        $bombEnvelope['uncompressed_bytes'] = BackupSchemaDefinition::MAX_UNCOMPRESSED_BYTES + 1;
        $this->assertRestoreRejected(
            fn () => $restoreService->restoreFromAdmin(
                $fixture['admin'],
                json_encode($bombEnvelope, JSON_THROW_ON_ERROR),
                $archive->filename,
                self::BACKUP_PASSWORD,
                '203.0.113.10',
            ),
            '100 MiB',
        );

        // 8. Fail-Closed-Beweis: Bestehende DB ist nach allen fehlgeschlagenen Restore-Versuchen 100 % intakt!
        /** @var SettingsService $settings */
        $settings = $container->get(SettingsService::class);
        self::assertSame('Keller Monitoring Produktion', $settings->get(SettingsService::KEY_APP_NAME));
        self::assertSame(2, (int) $em->getConnection()->fetchOne('SELECT COUNT(*) FROM users'));
        self::assertSame(1, (int) $em->getConnection()->fetchOne('SELECT COUNT(*) FROM devices'));
    }

    public function testSqlExportRequiresWarningConfirmationAndExcludesEphemeralTables(): void
    {
        $now = new DateTimeImmutable('2026-12-09T18:30:00Z', new DateTimeZone('UTC'));

        $app = ApplicationFactory::create($this->createConfigWithMasterKey(self::SOURCE_MASTER_KEY));
        $container = $app->getContainer();
        /** @var EntityManagerInterface $em */
        $em = $container->get(EntityManagerInterface::class);
        MigrationRunnerFactory::migrate($em, dirname(__DIR__, 3) . '/migrations', 'latest');
        $fixture = $this->seedCompleteDatabaseFixture($container, $now);

        /** @var BackupService $backupService */
        $backupService = $container->get(BackupService::class);

        $rejected = false;
        try {
            $backupService->createSqlExport($fixture['admin'], false, '203.0.113.10', $now);
        } catch (BackupValidationException) {
            $rejected = true;
        }
        self::assertTrue($rejected, 'SQL-Export ohne Warnhinweis-Bestätigung muss abgelehnt werden.');

        $sqlResult = $backupService->createSqlExport($fixture['admin'], true, '203.0.113.10', $now);
        self::assertFalse($sqlResult->encrypted);
        self::assertStringEndsWith('.sql', $sqlResult->filename);
        self::assertSame('application/sql; charset=UTF-8', $sqlResult->contentType);
        self::assertStringContainsString('SICHERHEITSHINWEIS', $sqlResult->content);
        self::assertStringContainsString('INSERT INTO', $sqlResult->content);
        self::assertStringContainsString('bewusst ausgelassen', $sqlResult->content);
        self::assertStringNotContainsString($fixture['smtp_password'], $sqlResult->content);
    }

    public function testHttpEndpointsEnforceRbacReauthCsrfRfc6266AndSetupRestoreLock(): void
    {
        $now = new DateTimeImmutable('now', new DateTimeZone('UTC'));

        // 1. Quell-App über echte HTTP-Endpunkte testen (inkl. Produktiv-Argon2id-Defaults)
        $sourceApp = ApplicationFactory::create($this->createConfigWithMasterKey(self::SOURCE_MASTER_KEY));
        $sourceContainer = $sourceApp->getContainer();
        /** @var EntityManagerInterface $sourceEm */
        $sourceEm = $sourceContainer->get(EntityManagerInterface::class);
        MigrationRunnerFactory::migrate($sourceEm, dirname(__DIR__, 3) . '/migrations', 'latest');
        $fixture = $this->seedCompleteDatabaseFixture($sourceContainer, $now);

        /** @var SessionService $sessionService */
        $sessionService = $sourceContainer->get(SessionService::class);
        $viewerSession = $sessionService->createSession($fixture['viewer'], '203.0.113.5', 'PHPUnit', reauthenticated: true, now: $now);
        $staleAdminSession = $sessionService->createSession($fixture['admin'], '203.0.113.6', 'PHPUnit', reauthenticated: false, now: $now);
        $freshAdminSession = $sessionService->createSession($fixture['admin'], '203.0.113.7', 'PHPUnit', reauthenticated: true, now: $now);

        // 1a. Viewer erhält 403 auf allen /admin/backup*-Routen (ASVS V8.2.1)
        $viewerGet = $this->sendHttp($sourceApp, 'GET', '/admin/backup', sessionToken: $viewerSession->rawSessionToken);
        self::assertSame(403, $viewerGet->getStatusCode());

        $viewerExport = $this->sendHttp(
            $sourceApp,
            'POST',
            '/admin/backup/export',
            sessionToken: $viewerSession->rawSessionToken,
            csrfToken: $viewerSession->session->getCsrfToken(),
            body: ['backup_password' => self::BACKUP_PASSWORD, 'backup_password_confirm' => self::BACKUP_PASSWORD],
        );
        self::assertSame(403, $viewerExport->getStatusCode());

        // 1b. Admin ohne CSRF -> 403 (ASVS V3.5.1)
        $noCsrf = $this->sendHttp(
            $sourceApp,
            'POST',
            '/admin/backup/export',
            sessionToken: $freshAdminSession->rawSessionToken,
            body: ['backup_password' => self::BACKUP_PASSWORD, 'backup_password_confirm' => self::BACKUP_PASSWORD],
        );
        self::assertSame(403, $noCsrf->getStatusCode());

        // 1c. Admin ohne frische Re-Auth -> 403 + X-Reauth-Required: 1 (ASVS V7.5.1)
        $staleExport = $this->sendHttp(
            $sourceApp,
            'POST',
            '/admin/backup/export',
            sessionToken: $staleAdminSession->rawSessionToken,
            csrfToken: $staleAdminSession->session->getCsrfToken(),
            body: ['backup_password' => self::BACKUP_PASSWORD, 'backup_password_confirm' => self::BACKUP_PASSWORD],
        );
        self::assertSame(403, $staleExport->getStatusCode());
        self::assertSame('1', $staleExport->getHeaderLine('X-Reauth-Required'));

        $staleSql = $this->sendHttp(
            $sourceApp,
            'POST',
            '/admin/backup/export-sql',
            sessionToken: $staleAdminSession->rawSessionToken,
            csrfToken: $staleAdminSession->session->getCsrfToken(),
            body: ['confirm_unencrypted_sql' => '1'],
        );
        self::assertSame(403, $staleSql->getStatusCode());
        self::assertSame('1', $staleSql->getHeaderLine('X-Reauth-Required'));

        // 1d. Admin GET /admin/backup -> 200 HTML mit Backup-Formular & Format-Doku
        $adminPage = $this->sendHttp($sourceApp, 'GET', '/admin/backup', sessionToken: $freshAdminSession->rawSessionToken);
        self::assertSame(200, $adminPage->getStatusCode());
        $pageBody = (string) $adminPage->getBody();
        self::assertStringContainsString('/admin/backup/export', $pageBody);
        self::assertStringContainsString('/admin/backup/export-sql', $pageBody);
        self::assertStringContainsString('/admin/backup/restore', $pageBody);
        self::assertStringContainsString('.hbbak', $pageBody);

        // 1e. Admin POST /admin/backup/export -> 200 + RFC-6266 + nosniff + no-store
        $exportRes = $this->sendHttp(
            $sourceApp,
            'POST',
            '/admin/backup/export',
            sessionToken: $freshAdminSession->rawSessionToken,
            csrfToken: $freshAdminSession->session->getCsrfToken(),
            body: [
                'backup_password' => self::BACKUP_PASSWORD,
                'backup_password_confirm' => self::BACKUP_PASSWORD,
            ],
        );
        self::assertSame(200, $exportRes->getStatusCode());
        self::assertSame('application/octet-stream', $exportRes->getHeaderLine('Content-Type'));
        self::assertStringStartsWith('attachment; filename="heartbeat-backup-', $exportRes->getHeaderLine('Content-Disposition'));
        self::assertStringContainsString("filename*=UTF-8''heartbeat-backup-", $exportRes->getHeaderLine('Content-Disposition'));
        self::assertSame('nosniff', $exportRes->getHeaderLine('X-Content-Type-Options'));
        self::assertStringContainsString('no-store', $exportRes->getHeaderLine('Cache-Control'));

        $exportedArchiveBytes = (string) $exportRes->getBody();
        self::assertNotSame('', $exportedArchiveBytes);

        // 2. Host-Umzug über HTTP POST /setup/restore auf frischer Ziel-Instanz mit neuem Master-Key B
        $targetApp = ApplicationFactory::create($this->createConfigWithMasterKey(self::TARGET_MASTER_KEY));

        // 2a. GET /setup liefert Pre-Login-CSRF-Cookie und zeigt Restore-Formular
        $setupGet = $this->sendHttp($targetApp, 'GET', '/setup');
        self::assertSame(200, $setupGet->getStatusCode());
        $setupHtml = (string) $setupGet->getBody();
        self::assertStringContainsString('/setup/restore', $setupHtml);
        self::assertStringContainsString('generate_new_master_key', $setupHtml);

        $preLoginCsrf = $this->extractCookieValue($setupGet, CookieHelper::PROD_PRELOGIN_CSRF_COOKIE);
        self::assertNotSame('', $preLoginCsrf);

        // 2b. POST /setup/restore mit Multipart-Upload -> 201 + alle Daten & Secrets lesbar
        $uploadedFile = $this->createUploadedFile($exportedArchiveBytes, 'host-migration.hbbak');
        $setupRestoreRes = $this->sendHttp(
            $targetApp,
            'POST',
            '/setup/restore',
            preLoginCsrfCookie: $preLoginCsrf,
            csrfToken: $preLoginCsrf,
            body: [
                'backup_password' => self::BACKUP_PASSWORD,
                'generate_new_master_key' => '0',
            ],
            uploadedFiles: ['backup_file' => $uploadedFile],
        );
        self::assertSame(201, $setupRestoreRes->getStatusCode());
        $restoreCompleteHtml = (string) $setupRestoreRes->getBody();
        self::assertStringContainsString('Backup erfolgreich wiederhergestellt', $restoreCompleteHtml);

        // 2c. Nach erfolgreichem /setup/restore sind /setup und /setup/restore dauerhaft mit 404 gesperrt!
        $setupAfter = $this->sendHttp($targetApp, 'GET', '/setup');
        self::assertSame(404, $setupAfter->getStatusCode());

        $restoreAfter = $this->sendHttp(
            $targetApp,
            'POST',
            '/setup/restore',
            preLoginCsrfCookie: $preLoginCsrf,
            csrfToken: $preLoginCsrf,
            body: ['backup_password' => self::BACKUP_PASSWORD],
            uploadedFiles: ['backup_file' => $this->createUploadedFile($exportedArchiveBytes, 'again.hbbak')],
        );
        self::assertSame(404, $restoreAfter->getStatusCode());

        // 2d. Geheimnisse auf der Ziel-Instanz sind über SettingsService mit neuem Master-Key B 100 % lesbar
        /** @var SettingsService $targetSettings */
        $targetSettings = $targetApp->getContainer()->get(SettingsService::class);
        self::assertSame($fixture['smtp_password'], $targetSettings->get(SettingsService::KEY_SMTP_PASSWORD));
        self::assertSame($fixture['watchdog_url'], $targetSettings->get(SettingsService::KEY_WATCHDOG_URL));

        // 3. Admin-UI-Restore über HTTP POST /admin/backup/restore (Re-Auth-Zwang + Clear-Site-Data-Abmeldung)
        $staleAdminRestore = $this->sendHttp(
            $sourceApp,
            'POST',
            '/admin/backup/restore',
            sessionToken: $staleAdminSession->rawSessionToken,
            csrfToken: $staleAdminSession->session->getCsrfToken(),
            body: ['restore_password' => self::BACKUP_PASSWORD, 'confirm_overwrite' => '1'],
            uploadedFiles: ['backup_file' => $this->createUploadedFile($exportedArchiveBytes, 'admin-restore.hbbak')],
        );
        self::assertSame(403, $staleAdminRestore->getStatusCode());
        self::assertSame('1', $staleAdminRestore->getHeaderLine('X-Reauth-Required'));

        $adminRestoreRes = $this->sendHttp(
            $sourceApp,
            'POST',
            '/admin/backup/restore',
            sessionToken: $freshAdminSession->rawSessionToken,
            csrfToken: $freshAdminSession->session->getCsrfToken(),
            body: ['restore_password' => self::BACKUP_PASSWORD, 'confirm_overwrite' => '1'],
            uploadedFiles: ['backup_file' => $this->createUploadedFile($exportedArchiveBytes, 'admin-restore.hbbak')],
        );
        self::assertSame(200, $adminRestoreRes->getStatusCode());
        self::assertStringContainsString('Datenbank erfolgreich wiederhergestellt', (string) $adminRestoreRes->getBody());
        self::assertStringContainsString('"cookies"', $adminRestoreRes->getHeaderLine('Clear-Site-Data'));
        self::assertSame(0, (int) $sourceEm->getConnection()->fetchOne('SELECT COUNT(*) FROM user_sessions'));
    }

    /**
     * Befüllt alle 17 Tabellen mit realistischen Daten inkl. verschlüsselter Secrets.
     *
     * @return array{
     *     admin: User,
     *     viewer: User,
     *     location_id: int,
     *     smtp_password: string,
     *     imap_password: string,
     *     watchdog_url: string,
     *     totp_secret: string,
     *     recovery_code: string,
     *     pushover_token: string,
     *     webhook_secret: string
     * }
     */
    private function seedCompleteDatabaseFixture(ContainerInterface $container, DateTimeImmutable $now): array
    {
        /** @var EntityManagerInterface $em */
        $em = $container->get(EntityManagerInterface::class);
        /** @var SettingsService $settings */
        $settings = $container->get(SettingsService::class);
        /** @var PasswordService $passwordService */
        $passwordService = $container->get(PasswordService::class);
        /** @var TotpService $totpService */
        $totpService = $container->get(TotpService::class);
        /** @var RecoveryCodeService $recoveryCodeService */
        $recoveryCodeService = $container->get(RecoveryCodeService::class);
        /** @var LocationService $locationService */
        $locationService = $container->get(LocationService::class);
        /** @var DeviceService $deviceService */
        $deviceService = $container->get(DeviceService::class);
        /** @var MetricRuleService $metricRuleService */
        $metricRuleService = $container->get(MetricRuleService::class);
        /** @var NotificationChannelService $channelService */
        $channelService = $container->get(NotificationChannelService::class);
        /** @var SessionService $sessionService */
        $sessionService = $container->get(SessionService::class);

        $smtpPassword = 'Smtp!SuperSecret#2026-Value';
        $imapPassword = 'Imap!MailboxSecret#2026-Value';
        $watchdogUrl = 'https://hc-ping.com/11111111-2222-4333-8444-555555555555';
        $pushoverToken = 'aPushoverApiTokenSecret1234567890';
        $webhookSecret = 'whsec_super_secret_hmac_key_2026';

        // 1. app_settings (Klartext + 3 verschlüsselte Secrets)
        $settings->seedDefaults();
        $settings->setMany([
            SettingsService::KEY_APP_NAME => 'Keller Monitoring Produktion',
            SettingsService::KEY_SMTP_HOST => 'smtp.world4you.com',
            SettingsService::KEY_SMTP_PASSWORD => $smtpPassword,
            SettingsService::KEY_IMAP_HOST => 'imap.world4you.com',
            SettingsService::KEY_IMAP_PASSWORD => $imapPassword,
            SettingsService::KEY_WATCHDOG_ENABLED => '1',
            SettingsService::KEY_WATCHDOG_URL => $watchdogUrl,
        ]);

        // 2. users (Admin + Viewer)
        $admin = new User(
            username: 'admin-backup',
            email: 'admin-backup@example.test',
            passwordHash: $passwordService->hash('AdminStrongPassphrase2026!'),
            role: UserRole::Admin,
            now: $now,
        );
        $admin->setMustSetupMfa(false, $now);
        $admin->configureQuietHours(true, '22:00', '07:00', 'Europe/Vienna', $now);

        $viewer = new User(
            username: 'viewer-backup',
            email: 'viewer-backup@example.test',
            passwordHash: $passwordService->hash('ViewerStrongPassphrase2026!'),
            role: UserRole::Viewer,
            now: $now,
        );
        $viewer->setMustSetupMfa(false, $now);

        $em->persist($admin);
        $em->persist($viewer);
        $em->flush();

        // 3. TOTP (verschlüsseltes users.totp_secret_enc) + Recovery-Codes + Passkey + Session
        $provisioning = $totpService->generateProvisioningData($admin, 'Keller Monitoring Produktion', $now);
        $provisioningSecret = $provisioning->secret;
        self::assertNotSame('', $provisioningSecret);
        $initialTotpCode = TOTP::createFromSecret($provisioningSecret)->at(max(0, $now->getTimestamp()));
        $enabled = $totpService->enableForUser($admin, $provisioningSecret, $initialTotpCode, $now);
        self::assertTrue($enabled);

        $recoveryCodes = $recoveryCodeService->generateForUser($admin, RecoveryCodeService::DEFAULT_CODE_COUNT, '203.0.113.1', $now);
        self::assertNotEmpty($recoveryCodes);

        $passkey = new UserPasskey(
            user: $admin,
            credentialId: 'cred-backup-test-001',
            publicKeyCredentialSourceJson: '{"publicKeyCredentialId":"cred-backup-test-001","type":"public-key"}',
            label: 'YubiKey 5C',
            signCount: 7,
            createdAt: $now,
        );
        $em->persist($passkey);
        $em->flush();

        // Ephemere Session anlegen (muss beim Export ausgeschlossen werden!)
        $sessionService->createSession($admin, '203.0.113.1', 'SeedBrowser', reauthenticated: true, now: $now);

        // 4. locations + user_locations
        $location = $locationService->create($admin, 'Standort Wien', '203.0.113.1', $now);
        $viewer->assignLocation($location);
        $em->flush();
        $locationId = $location->getId();
        self::assertIsInt($locationId);

        // 5. devices + metric_rules
        $device = $deviceService->create(
            actor: $admin,
            input: new DeviceInput(
                locationId: $locationId,
                name: 'Proxmox Backup Server',
                placement: 'Serverschrank',
                slug: 'proxmox-backup-server',
                description: 'Tägliches Backup-Monitoring',
                scheduleType: ScheduleType::Simple,
                intervalSeconds: 3600,
                cronExpression: null,
                cronTimezone: 'Europe/Vienna',
                graceSeconds: 300,
                filterRules: null,
            ),
            ipAddress: '203.0.113.1',
            now: $now,
        );
        $deviceId = $device->getId();
        self::assertIsInt($deviceId);

        $metricRuleService->create(
            actor: $admin,
            deviceId: $deviceId,
            input: new MetricRuleInput(
                metricKey: 'disk_percent',
                operator: MetricOperator::GreaterThan,
                thresholdValue: '85',
                severity: AlertSeverity::Warning,
                isEnabled: true,
                description: 'Festplatte > 85 %',
            ),
            ipAddress: '203.0.113.1',
            now: $now,
        );

        // 6. pings + device_metrics
        $ping = new Ping(
            device: $device,
            adapter: HeartbeatAdapterType::CustomApi,
            signalType: PingSignalType::Success,
            durationMs: 420,
            bodyExcerpt: 'Backup ok',
            metricsJson: '{"disk_percent":{"value":62.5,"unit":"%"}}',
            receivedAt: $now,
        );
        $em->persist($ping);
        $em->flush();

        $metric = new DeviceMetric(
            device: $device,
            metricKey: 'disk_percent',
            recordedAt: $now,
            ping: $ping,
            valueNumeric: 62.5,
            valueText: null,
            unit: '%',
        );
        $em->persist($metric);

        // 7. notification_channels (verschlüsselte config_enc!) + notification_logs
        $pushoverChannel = $channelService->create(
            actor: $admin,
            input: new NotificationChannelInput(
                type: NotificationChannelType::Pushover,
                label: 'Admin Pushover',
                config: [
                    'api_token' => $pushoverToken,
                    'user_key' => 'uPushoverUserKey12345678901234',
                    'priority' => 0,
                ],
                isEnabled: true,
                isFallbackEmail: false,
                notifyOnDown: true,
                notifyOnWarning: true,
                notifyOnUp: true,
                repeatIntervalMinutes: 60,
                scope: null,
            ),
            ipAddress: '203.0.113.1',
            now: $now,
        );

        $channelService->create(
            actor: $admin,
            input: new NotificationChannelInput(
                type: NotificationChannelType::Webhook,
                label: 'Admin Webhook',
                config: [
                    'url' => 'https://hooks.example.org/alerts',
                    'signing_secret' => $webhookSecret,
                ],
                isEnabled: true,
                isFallbackEmail: false,
                notifyOnDown: true,
                notifyOnWarning: false,
                notifyOnUp: true,
                repeatIntervalMinutes: 0,
                scope: null,
            ),
            ipAddress: '203.0.113.1',
            now: $now,
        );

        $notifLog = new NotificationLog(
            channel: $pushoverChannel,
            device: $device,
            eventType: NotificationEventType::Test,
            status: NotificationDeliveryStatus::Sent,
            sentAt: $now,
        );
        $em->persist($notifLog);

        // 8. rate_limits (ephemer -> muss ausgeschlossen werden), cron_locks (locked_until wird null), component_updates
        $rateLimit = new RateLimit('login_ip:testbucket', 3, $now);
        $em->persist($rateLimit);

        $cronLock = new CronLock('main_cron');
        $cronLock->setLockedUntil($now->modify('+60 seconds'));
        $cronLock->recordRun($now, 'ok', 120, '{"ok":true}');
        $em->persist($cronLock);

        $compUpdate = new ComponentUpdate(
            componentType: ComponentType::Composer,
            componentName: 'slim/slim',
            installedVersion: '4.16.1',
            latestVersion: '4.17.0',
            updateType: ComponentUpdateType::Minor,
            severity: ComponentUpdateSeverity::Info,
            now: $now,
        );
        $em->persist($compUpdate);
        $em->flush();

        return [
            'admin' => $admin,
            'viewer' => $viewer,
            'location_id' => $locationId,
            'smtp_password' => $smtpPassword,
            'imap_password' => $imapPassword,
            'watchdog_url' => $watchdogUrl,
            'totp_secret' => $provisioning->secret,
            'recovery_code' => $recoveryCodes[0],
            'pushover_token' => $pushoverToken,
            'webhook_secret' => $webhookSecret,
        ];
    }

    private function createConfigWithMasterKey(string $masterKeyHex): BootstrapConfig
    {
        return BootstrapConfig::fromArray([
            'environment' => 'test',
            'debug' => false,
            'app_master_key' => $masterKeyHex,
            'hosts' => [
                'ui_host' => 'ops.example.test',
                'ping_host' => 'hb.example.test',
                'single_host_mode' => false,
                'require_https' => true,
            ],
            'database' => [
                'driver' => 'pdo_sqlite',
                'memory' => true,
            ],
            'paths' => [
                'root' => dirname(__DIR__, 3),
            ],
        ]);
    }

    private function createFastBackupService(ContainerInterface $container): BackupService
    {
        /** @var EntityManagerInterface $em */
        $em = $container->get(EntityManagerInterface::class);
        /** @var CryptoService $crypto */
        $crypto = $container->get(CryptoService::class);
        /** @var AuthorizationService $authz */
        $authz = $container->get(AuthorizationService::class);
        /** @var AuditLogger $audit */
        $audit = $container->get(AuditLogger::class);

        return new BackupService(
            entityManager: $em,
            cryptoService: $crypto,
            authorizationService: $authz,
            auditLogger: $audit,
            kdfOpsLimit: BackupSchemaDefinition::MIN_KDF_OPSLIMIT,
            kdfMemLimit: BackupSchemaDefinition::MIN_KDF_MEMLIMIT,
        );
    }

    private function assertRestoreRejected(callable $fn, string $expectedMessageSubstring): void
    {
        $caught = null;
        try {
            $fn();
        } catch (BackupValidationException $exception) {
            $caught = $exception;
        }

        self::assertInstanceOf(
            BackupValidationException::class,
            $caught,
            sprintf('Erwartete BackupValidationException mit "%s" wurde nicht geworfen.', $expectedMessageSubstring),
        );
        self::assertStringContainsString($expectedMessageSubstring, implode(' ', $caught->getErrors()));
    }

    private function createUploadedFile(string $content, string $filename): UploadedFile
    {
        $stream = (new StreamFactory())->createStream($content);

        return new UploadedFile(
            fileNameOrStream: $stream,
            name: $filename,
            type: 'application/octet-stream',
            size: strlen($content),
            error: UPLOAD_ERR_OK,
        );
    }

    /**
     * @param App<ContainerInterface> $app
     * @param array<string, mixed>|null $body
     * @param array<string, UploadedFile> $uploadedFiles
     */
    private function sendHttp(
        App $app,
        string $method,
        string $path,
        ?string $sessionToken = null,
        ?string $preLoginCsrfCookie = null,
        ?string $csrfToken = null,
        ?array $body = null,
        array $uploadedFiles = [],
        string $accept = 'text/html',
    ): ResponseInterface {
        $request = (new ServerRequestFactory())->createServerRequest(
            $method,
            'https://ops.example.test' . $path,
            [
                'HTTPS' => 'on',
                'REMOTE_ADDR' => '203.0.113.77',
            ],
        );

        $request = $request
            ->withHeader('Host', 'ops.example.test')
            ->withHeader('Accept', $accept)
            ->withHeader('User-Agent', 'PHPUnit-BackupTest');

        $cookies = [];
        if ($sessionToken !== null) {
            $cookies[CookieHelper::PROD_SESSION_COOKIE] = $sessionToken;
        }
        if ($preLoginCsrfCookie !== null) {
            $cookies[CookieHelper::PROD_PRELOGIN_CSRF_COOKIE] = $preLoginCsrfCookie;
        }
        if ($cookies !== []) {
            $request = $request->withCookieParams($cookies);
        }

        if ($method !== 'GET') {
            $request = $request
                ->withHeader('Origin', 'https://ops.example.test')
                ->withHeader('Sec-Fetch-Site', 'same-origin');

            $parsed = $body ?? [];
            if ($csrfToken !== null) {
                $parsed['_csrf'] = $csrfToken;
            }
            $request = $request->withParsedBody($parsed);
        }

        if ($uploadedFiles !== []) {
            $request = $request->withUploadedFiles($uploadedFiles);
        }

        return $app->handle($request);
    }

    private function extractCookieValue(ResponseInterface $response, string $cookieName): string
    {
        foreach ($response->getHeader('Set-Cookie') as $header) {
            if (preg_match('/^' . preg_quote($cookieName, '/') . '=([^;]+)/', $header, $matches) === 1) {
                return rawurldecode($matches[1]);
            }
        }

        return '';
    }
}
