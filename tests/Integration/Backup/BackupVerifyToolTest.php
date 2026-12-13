<?php

declare(strict_types=1);

namespace App\Tests\Integration\Backup;

use App\Application\Service\Backup\BackupService;
use App\Application\Service\Backup\CloudBackupService;
use App\Application\Service\Device\DeviceInput;
use App\Application\Service\Device\DeviceService;
use App\Application\Service\Location\LocationService;
use App\Application\Service\SettingsService;
use App\Bootstrap\ContainerFactory;
use App\Config\BootstrapConfig;
use App\Domain\Entity\User;
use App\Domain\Enum\ScheduleType;
use App\Domain\Enum\UserRole;
use App\Infrastructure\Crypto\PasswordService;
use App\Infrastructure\Persistence\MigrationRunnerFactory;
use DateTimeImmutable;
use DateTimeZone;
use Doctrine\ORM\EntityManagerInterface;
use PHPUnit\Framework\TestCase;

/**
 * Integrationstests für das lokale Backup-Prüfwerkzeug `tools/verify-backup.php` (E-016).
 */
final class BackupVerifyToolTest extends TestCase
{
    private const string SOURCE_MASTER_KEY = '3333333333333333333333333333333333333333333333333333333333333333';
    private const string VERIFY_MASTER_KEY = '4444444444444444444444444444444444444444444444444444444444444444';
    private const string BACKUP_PASSPHRASE = 'verify-backup-local-passphrase-2026!';

    public function testVerifyBackupToolValidatesEncryptedArchiveAndRejectsWrongPasswordOrTampering(): void
    {
        $rootDir = dirname(__DIR__, 3);
        $now = new DateTimeImmutable('2026-12-13T18:00:00Z', new DateTimeZone('UTC'));

        $config = BootstrapConfig::fromArray([
            'environment' => 'test',
            'debug' => false,
            'app_master_key' => self::SOURCE_MASTER_KEY,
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
                'root' => $rootDir,
            ],
        ]);

        $container = ContainerFactory::create($config);
        /** @var EntityManagerInterface $em */
        $em = $container->get(EntityManagerInterface::class);
        MigrationRunnerFactory::migrate($em, $rootDir . '/migrations', 'latest');

        /** @var PasswordService $passwordService */
        $passwordService = $container->get(PasswordService::class);
        $admin = new User(
            username: 'verify-admin',
            email: 'admin@example.test',
            passwordHash: $passwordService->hash('SuperSecretAdminPass!2026'),
            role: UserRole::Admin,
            now: $now,
        );
        $em->persist($admin);
        $em->flush();

        /** @var SettingsService $settingsService */
        $settingsService = $container->get(SettingsService::class);
        $settingsService->set(SettingsService::KEY_SMTP_PASSWORD, 's3cr3t-smtp-value', true);

        /** @var CloudBackupService $cloudBackupService */
        $cloudBackupService = $container->get(CloudBackupService::class);
        $cloudBackupService->saveTarget($admin, null, [
            'name' => 'Verify Google Drive',
            'provider' => 'google_drive',
            'is_enabled' => '1',
            'retention_count' => '7',
            'client_id' => 'verify-gd-client',
            'client_secret' => 'verify-gd-secret',
            'refresh_token' => 'verify-gd-refresh',
            'folder_name' => 'Heartbeat-Backups',
        ], '127.0.0.1', $now);

        /** @var LocationService $locationService */
        $locationService = $container->get(LocationService::class);
        $location = $locationService->create($admin, 'Wien-Test', '127.0.0.1', $now);

        /** @var DeviceService $deviceService */
        $deviceService = $container->get(DeviceService::class);
        $deviceService->create(
            actor: $admin,
            input: new DeviceInput(
                locationId: (int) $location->getId(),
                name: 'Backup-Check-Node',
                slug: 'backup-check-node',
                scheduleType: ScheduleType::Simple,
                intervalSeconds: 300,
                graceSeconds: 60,
            ),
            ipAddress: '127.0.0.1',
            now: $now,
        );

        /** @var BackupService $backupService */
        $backupService = $container->get(BackupService::class);
        $archive = $backupService->createEncryptedBackup(
            $admin,
            self::BACKUP_PASSPHRASE,
            self::BACKUP_PASSPHRASE,
            '127.0.0.1',
            $now,
        );

        $tmpDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'hm-verify-test-' . bin2hex(random_bytes(6));
        self::assertTrue(mkdir($tmpDir, 0700, true));

        try {
            $backupPath = $tmpDir . DIRECTORY_SEPARATOR . $archive->filename;
            self::assertNotFalse(file_put_contents($backupPath, $archive->content));

            // 1. Gültiges Backup + korrekte Passphrase -> Exit 0 & vollständige Integrität
            $sqliteOk = $tmpDir . DIRECTORY_SEPARATOR . 'ok' . DIRECTORY_SEPARATOR . 'verify.sqlite';
            [$exitOk, $stdoutOk, $stderrOk] = $this->runVerifyCli(
                $rootDir . '/tools/verify-backup.php',
                $backupPath,
                $sqliteOk,
                self::VERIFY_MASTER_KEY,
                self::BACKUP_PASSPHRASE,
            );
            self::assertSame(0, $exitOk, 'STDERR: ' . $stderrOk . ' STDOUT: ' . $stdoutOk);

            /** @var array<string, mixed> $decodedOk */
            $decodedOk = json_decode($stdoutOk, true, 512, JSON_THROW_ON_ERROR);
            self::assertSame('ok', $decodedOk['status']);
            self::assertSame('ok', $decodedOk['sqlite_integrity']);
            self::assertSame(0, $decodedOk['foreign_key_violations']);
            self::assertSame(1, $decodedOk['active_admins']);
            self::assertSame(1, $decodedOk['restored_users']);
            self::assertSame(1, $decodedOk['restored_locations']);
            self::assertSame(1, $decodedOk['restored_devices']);
            self::assertIsArray($decodedOk['re_encrypted_secrets']);
            self::assertGreaterThanOrEqual(2, $decodedOk['re_encrypted_secrets']['verified_decryptable']);
            self::assertSame([], $decodedOk['re_encrypted_secrets']['errors']);
            self::assertIsArray($decodedOk['table_counts']);
            self::assertSame(1, $decodedOk['table_counts']['cloud_backup_targets']);

            // 2. Falsches Passwort -> Exit 2
            $sqliteWrong = $tmpDir . DIRECTORY_SEPARATOR . 'wrong' . DIRECTORY_SEPARATOR . 'verify.sqlite';
            [$exitWrong, $stdoutWrong] = $this->runVerifyCli(
                $rootDir . '/tools/verify-backup.php',
                $backupPath,
                $sqliteWrong,
                self::VERIFY_MASTER_KEY,
                'completely-wrong-passphrase-2026!',
            );
            self::assertSame(2, $exitWrong);
            self::assertStringContainsString('"status": "invalid"', $stdoutWrong);

            // 3. Manipulierte Datei -> Exit 2
            $tamperedPath = $tmpDir . DIRECTORY_SEPARATOR . 'tampered.hbbak';
            $tamperedBytes = $archive->content;
            $tamperedBytes[strlen($tamperedBytes) - 1] = chr(ord($tamperedBytes[strlen($tamperedBytes) - 1]) ^ 0xFF);
            self::assertNotFalse(file_put_contents($tamperedPath, $tamperedBytes));

            $sqliteTampered = $tmpDir . DIRECTORY_SEPARATOR . 'tampered' . DIRECTORY_SEPARATOR . 'verify.sqlite';
            [$exitTampered] = $this->runVerifyCli(
                $rootDir . '/tools/verify-backup.php',
                $tamperedPath,
                $sqliteTampered,
                self::VERIFY_MASTER_KEY,
                self::BACKUP_PASSPHRASE,
            );
            self::assertSame(2, $exitTampered);
        } finally {
            $this->removeDirectoryRecursive($tmpDir);
        }
    }

    /**
     * @return array{0: int, 1: string, 2: string}
     */
    private function runVerifyCli(
        string $scriptPath,
        string $backupPath,
        string $sqlitePath,
        string $masterKeyHex,
        string $passphrase,
    ): array {
        $cmd = [PHP_BINARY, $scriptPath, $backupPath, $sqlitePath, $masterKeyHex, '--json'];
        $descriptors = [
            0 => ['pipe', 'r'],
            1 => ['pipe', 'w'],
            2 => ['pipe', 'w'],
        ];

        $proc = proc_open($cmd, $descriptors, $pipes);
        self::assertIsResource($proc);

        fwrite($pipes[0], $passphrase . "\n");
        fclose($pipes[0]);

        $stdout = (string) stream_get_contents($pipes[1]);
        $stderr = (string) stream_get_contents($pipes[2]);
        fclose($pipes[1]);
        fclose($pipes[2]);

        $exitCode = proc_close($proc);

        return [$exitCode, $stdout, $stderr];
    }

    private function removeDirectoryRecursive(string $dir): void
    {
        if (!is_dir($dir)) {
            return;
        }
        $items = scandir($dir);
        if (!is_array($items)) {
            return;
        }
        foreach ($items as $item) {
            if ($item === '.' || $item === '..') {
                continue;
            }
            $path = $dir . DIRECTORY_SEPARATOR . $item;
            if (is_dir($path)) {
                $this->removeDirectoryRecursive($path);
            } else {
                @unlink($path);
            }
        }
        @rmdir($dir);
    }
}
