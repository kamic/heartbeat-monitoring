<?php

declare(strict_types=1);

/**
 * Lokales CLI-Werkzeug zur Integritäts- & Restore-Prüfung einer `.hbbak`-Backup-Datei (E-016).
 *
 * Wird über `scripts/verify-backup.sh` aufgerufen und durch die Release-Build-Skripte
 * (`tools/`-Ausschluss) niemals in Produktions-Releases aufgenommen.
 *
 * Verwendung:
 *   php tools/verify-backup.php <backup.hbbak> <sqlite-pfad> <master-key-hex> [--json]
 *   (Passphrase wird sicher über STDIN eingelesen – kein Klartext-Passwort als CLI-Argument!)
 */

use App\Application\Service\Backup\BackupException;
use App\Application\Service\Backup\BackupSchemaDefinition;
use App\Application\Service\Backup\BackupValidationException;
use App\Application\Service\Backup\RestoreService;
use App\Bootstrap\ContainerFactory;
use App\Config\BootstrapConfig;
use App\Infrastructure\Crypto\CryptoService;
use Doctrine\DBAL\Connection;

if (PHP_SAPI !== 'cli') {
    fwrite(STDERR, "Dieses Werkzeug darf nur über die Kommandozeile (CLI) ausgeführt werden.\n");
    exit(1);
}

require dirname(__DIR__) . '/vendor/autoload.php';
date_default_timezone_set('UTC');

/** @var list<string> $argv */
$args = array_slice($argv, 1);
$jsonOutput = false;
$positional = [];

foreach ($args as $arg) {
    if ($arg === '--json') {
        $jsonOutput = true;
        continue;
    }
    $positional[] = $arg;
}

if (count($positional) !== 3) {
    fwrite(STDERR, "Verwendung: php tools/verify-backup.php <backup.hbbak> <sqlite-pfad> <master-key-hex> [--json]\n");
    exit(1);
}

[$backupPath, $sqlitePath, $masterKeyHex] = $positional;

if (!is_file($backupPath) || !is_readable($backupPath)) {
    fwrite(STDERR, sprintf("Backup-Datei nicht gefunden oder nicht lesbar: %s\n", $backupPath));
    exit(1);
}

if (preg_match('/^[0-9a-f]{64}$/i', $masterKeyHex) !== 1) {
    fwrite(STDERR, "Ungültiger temporärer Master-Key (erwartet 64 Hex-Zeichen).\n");
    exit(1);
}

$fileSize = filesize($backupPath);
if ($fileSize === false || $fileSize <= 0) {
    fwrite(STDERR, "Backup-Datei ist leer.\n");
    exit(2);
}
if ($fileSize > BackupSchemaDefinition::MAX_UPLOAD_BYTES) {
    fwrite(STDERR, sprintf(
        "Backup-Datei überschreitet das Limit von %d Bytes (%d Bytes).\n",
        BackupSchemaDefinition::MAX_UPLOAD_BYTES,
        $fileSize,
    ));
    exit(2);
}

$rawPassphrase = fgets(STDIN);
if (!is_string($rawPassphrase)) {
    fwrite(STDERR, "Keine Backup-Passphrase über STDIN erhalten.\n");
    exit(2);
}
$passphrase = rtrim($rawPassphrase, "\r\n");
if ($passphrase === '') {
    fwrite(STDERR, "Backup-Passphrase darf nicht leer sein.\n");
    exit(2);
}

$archiveBytes = file_get_contents($backupPath);
if (!is_string($archiveBytes) || $archiveBytes === '') {
    fwrite(STDERR, "Backup-Datei konnte nicht eingelesen werden.\n");
    exit(1);
}

$workDir = dirname($sqlitePath);
$cacheDir = $workDir . DIRECTORY_SEPARATOR . 'cache';
$logsDir = $workDir . DIRECTORY_SEPARATOR . 'logs';
foreach ([$workDir, $cacheDir, $logsDir] as $dir) {
    if (!is_dir($dir) && !mkdir($dir, 0700, true) && !is_dir($dir)) {
        fwrite(STDERR, sprintf("Konnte Arbeitsverzeichnis nicht anlegen: %s\n", $dir));
        exit(1);
    }
}

$config = BootstrapConfig::fromArray([
    'environment' => 'development',
    'debug' => false,
    'app_master_key' => strtolower($masterKeyHex),
    'hosts' => [
        'ui_host' => '127.0.0.1:8081',
        'ping_host' => '127.0.0.1:8081',
        'single_host_mode' => true,
        'require_https' => false,
    ],
    'database' => [
        'driver' => 'pdo_sqlite',
        'path' => $sqlitePath,
    ],
    'paths' => [
        'root' => dirname(__DIR__),
        'cache' => $cacheDir,
        'logs' => $logsDir,
    ],
]);

try {
    $container = ContainerFactory::create($config);
    /** @var RestoreService $restoreService */
    $restoreService = $container->get(RestoreService::class);
    /** @var Connection $connection */
    $connection = $container->get(Connection::class);
    /** @var CryptoService $crypto */
    $crypto = $container->get(CryptoService::class);

    $result = $restoreService->restoreDuringSetup(
        archiveBytes: $archiveBytes,
        originalFilename: basename($backupPath),
        backupPassword: $passphrase,
        generateNewMasterKey: false,
        ipAddress: '127.0.0.1',
    );

    // 1. SQLite Integritäts- & Fremdschlüssel-Prüfung
    $integrityRaw = $connection->fetchOne('PRAGMA integrity_check');
    $integrityOk = is_string($integrityRaw) && strtolower(trim($integrityRaw)) === 'ok';
    $fkViolations = $connection->fetchAllAssociative('PRAGMA foreign_key_check');

    // 2. Aktive Admins prüfen
    $activeAdminCount = (int) $connection->fetchOne(
        "SELECT COUNT(*) FROM users WHERE role = 'admin' AND is_active = 1",
    );

    // 3. Re-verschlüsselte Secrets per CryptoService gegenprüfen
    $verifiedSecrets = 0;
    $secretDecryptErrors = [];

    /** @var list<array{setting_key: string, setting_value: string|null}> $encSettings */
    $encSettings = $connection->fetchAllAssociative(
        "SELECT setting_key, setting_value FROM app_settings WHERE is_encrypted = 1 AND setting_value IS NOT NULL AND setting_value != ''",
    );
    foreach ($encSettings as $row) {
        try {
            $crypto->decrypt((string) $row['setting_value'], 'app_settings:' . $row['setting_key']);
            $verifiedSecrets++;
        } catch (Throwable $e) {
            $secretDecryptErrors[] = 'app_settings.' . $row['setting_key'] . ': ' . $e->getMessage();
        }
    }

    /** @var list<array{id: int|string, user_id: int|string, type: string, config_enc: string|null}> $encChannels */
    $encChannels = $connection->fetchAllAssociative(
        "SELECT id, user_id, type, config_enc FROM notification_channels WHERE config_enc IS NOT NULL AND config_enc != ''",
    );
    foreach ($encChannels as $row) {
        try {
            $aad = sprintf('notification_channels:user:%d:type:%s', (int) $row['user_id'], $row['type']);
            $crypto->decrypt((string) $row['config_enc'], $aad);
            $verifiedSecrets++;
        } catch (Throwable $e) {
            $secretDecryptErrors[] = 'notification_channels#' . $row['id'] . ': ' . $e->getMessage();
        }
    }

    /** @var list<array{id: int|string, totp_secret_enc: string|null}> $encTotp */
    $encTotp = $connection->fetchAllAssociative(
        "SELECT id, totp_secret_enc FROM users WHERE totp_secret_enc IS NOT NULL AND totp_secret_enc != ''",
    );
    foreach ($encTotp as $row) {
        try {
            $crypto->decrypt((string) $row['totp_secret_enc'], 'users:totp:' . (string) $row['id']);
            $verifiedSecrets++;
        } catch (Throwable $e) {
            $secretDecryptErrors[] = 'users#' . $row['id'] . '.totp: ' . $e->getMessage();
        }
    }

    /** @var list<array{id: int|string, provider: string, config_enc: string}> $cloudRows */
    $cloudRows = $connection->fetchAllAssociative(
        "SELECT id, provider, config_enc FROM cloud_backup_targets WHERE config_enc IS NOT NULL AND config_enc != ''",
    );
    foreach ($cloudRows as $row) {
        try {
            $aad = 'cloud_backup_targets:provider:' . $row['provider'];
            $cryptoService->decrypt($row['config_enc'], $aad);
            $verifiedSecrets++;
        } catch (Throwable $e) {
            $secretDecryptErrors[] = 'cloud_backup_targets#' . $row['id'] . ': ' . $e->getMessage();
        }
    }

    $ok = $integrityOk && $fkViolations === [] && $secretDecryptErrors === [];

    $summary = [
        'status' => $ok ? 'ok' : 'failed',
        'file' => basename($backupPath),
        'file_bytes' => $fileSize,
        'schema_version' => $result->schemaVersion,
        'backup_created_at_utc' => $result->backupCreatedAt,
        'sqlite_integrity' => $integrityOk ? 'ok' : (is_string($integrityRaw) ? $integrityRaw : 'error'),
        'foreign_key_violations' => count($fkViolations),
        'active_admins' => $activeAdminCount,
        'restored_users' => $result->restoredUserCount,
        'restored_locations' => $result->restoredLocationCount,
        'restored_devices' => $result->restoredDeviceCount,
        're_encrypted_secrets' => [
            'settings' => $result->reEncryptedSettingsCount,
            'totp' => $result->reEncryptedTotpCount,
            'channels' => $result->reEncryptedChannelsCount,
            'verified_decryptable' => $verifiedSecrets,
            'errors' => $secretDecryptErrors,
        ],
        'table_counts' => $result->tableCounts,
    ];

    if ($jsonOutput) {
        echo json_encode($summary, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) . "\n";
        exit($ok ? 0 : 2);
    }

    echo "=== Backup-Integritäts- & Restore-Prüfung ===\n";
    echo sprintf("  Datei               : %s (%d Bytes)\n", $summary['file'], $summary['file_bytes']);
    echo sprintf("  Backup erstellt UTC : %s\n", $summary['backup_created_at_utc']);
    echo sprintf("  Schema-Version      : %s\n", $summary['schema_version']);
    echo sprintf("  SQLite-Integrität   : %s\n", $summary['sqlite_integrity']);
    echo sprintf("  FK-Verletzungen     : %d\n", $summary['foreign_key_violations']);
    echo sprintf(
        "  Wiederhergestellt   : %d Benutzer (%d aktive Admins), %d Standorte, %d Geräte\n",
        $summary['restored_users'],
        $summary['active_admins'],
        $summary['restored_locations'],
        $summary['restored_devices'],
    );
    echo sprintf(
        "  Secrets neu verschl.: %d Settings, %d TOTP, %d Kanäle (%d erfolgreich entschlüsselt)\n",
        $result->reEncryptedSettingsCount,
        $result->reEncryptedTotpCount,
        $result->reEncryptedChannelsCount,
        $verifiedSecrets,
    );
    echo "  Tabellen-Übersicht  :\n";
    foreach ($result->tableCounts as $table => $count) {
        if ($count > 0) {
            echo sprintf("    - %-28s %d\n", $table, $count);
        }
    }

    if ($activeAdminCount === 0) {
        fwrite(STDERR, "  [WARN] Backup enthält keinen aktiven Admin-Benutzer!\n");
    }
    if ($secretDecryptErrors !== []) {
        foreach ($secretDecryptErrors as $err) {
            fwrite(STDERR, "  [FEHLER] Secret-Prüfung: {$err}\n");
        }
    }

    exit($ok ? 0 : 2);
} catch (BackupValidationException $e) {
    if ($jsonOutput) {
        echo json_encode([
            'status' => 'invalid',
            'errors' => $e->getErrors(),
        ], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) . "\n";
    } else {
        fwrite(STDERR, "[FEHLER] Backup-Validierung fehlgeschlagen:\n");
        foreach ($e->getErrors() as $err) {
            fwrite(STDERR, "  - {$err}\n");
        }
    }
    exit(2);
} catch (BackupException $e) {
    if ($jsonOutput) {
        echo json_encode([
            'status' => 'error',
            'error' => $e->getMessage(),
        ], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) . "\n";
    } else {
        fwrite(STDERR, "[FEHLER] Backup-Fehler: {$e->getMessage()}\n");
    }
    exit(2);
} catch (Throwable $e) {
    fwrite(STDERR, "[FEHLER] Unerwarteter Fehler: {$e->getMessage()}\n");
    exit(1);
}
