<?php

declare(strict_types=1);

namespace App\Application\Service\Backup;

use App\Application\Security\AuthorizationService;
use App\Domain\Entity\CloudBackupTarget;
use App\Domain\Entity\User;
use App\Domain\Enum\AuditSeverity;
use App\Domain\Enum\CloudBackupProvider;
use App\Domain\Enum\NotificationChannelType;
use App\Infrastructure\Crypto\CryptoService;
use App\Infrastructure\Logging\AuditLogger;
use DateTimeImmutable;
use DateTimeZone;
use Doctrine\DBAL\Connection;
use Doctrine\ORM\EntityManagerInterface;
use JsonException;
use Throwable;

/**
 * Pure-PHP-Backup-Service für verschlüsselte portable Komplett-Archive (`.hbbak`)
 * und optionalen unverschlüsselten SQL-Export (ADR-06 / T6.7).
 *
 * Umgesetzte OWASP-ASVS-5.0.0-Anforderungen:
 * - V5.4.1 / V5.4.2: Serverseitig erzeugte Dateinamen und RFC-6266-konforme Download-Header
 * - V8.2.1: Strikte Admin-Autorisierung über `AuthorizationService`
 * - V11.3.2 / V11.3.3: Authentifizierte Verschlüsselung (XChaCha20-Poly1305) mit AAD über den kompletten Header
 * - V11.4.4: Argon2id-Schlüsselableitung mit frischem 16-Byte-CSPRNG-Salt pro Backup
 * - V16.2.1 / V16.4.1: Strukturiertes Audit-Logging ohne Passwörter oder Secrets
 */
final readonly class BackupService
{
    /**
     * @param int<2, 10> $kdfOpsLimit
     * @param int<8388608, 268435456> $kdfMemLimit
     */
    public function __construct(
        private EntityManagerInterface $entityManager,
        private CryptoService $cryptoService,
        private AuthorizationService $authorizationService,
        private AuditLogger $auditLogger,
        private int $kdfOpsLimit = BackupSchemaDefinition::DEFAULT_KDF_OPSLIMIT,
        private int $kdfMemLimit = BackupSchemaDefinition::DEFAULT_KDF_MEMLIMIT,
    ) {
    }

    /**
     * Erzeugt ein portables, passwortgeschütztes & AEAD-verschlüsseltes Komplett-Archiv (`.hbbak`).
     *
     * Alle mit dem aktuellen `APP_MASTER_KEY` verschlüsselten DB-Felder (`app_settings`,
     * `users.totp_secret_enc`, `notification_channels.config_enc`) werden entschlüsselt und
     * ausschließlich innerhalb des äußeren Argon2id+XChaCha20-Poly1305-Payloads abgelegt,
     * sodass ein Restore auf einem frischen Host mit neuem `APP_MASTER_KEY` nahtlos möglich ist.
     */
    public function createEncryptedBackup(
        User $actor,
        string $backupPassword,
        string $backupPasswordConfirm,
        string $ipAddress,
        ?DateTimeImmutable $now = null,
    ): BackupArchiveResult {
        $this->authorizationService->assertAdmin($actor, 'backup.export', $ipAddress);

        $errors = $this->validateBackupPassword($backupPassword, $backupPasswordConfirm);
        if ($errors !== []) {
            throw new BackupValidationException($errors);
        }

        return $this->buildEncryptedBackupArchive(
            backupPassword: $backupPassword,
            actorUserId: $actor->getId(),
            ipAddress: $ipAddress,
            trigger: 'manual_download',
            now: $now,
        );
    }

    /**
     * Erzeugt ein verschlüsseltes `.hbbak`-Archiv für automatisierte/geplante Cloud-Backups (E-017).
     *
     * Läuft entweder aus dem Cron-Kontext (`actorUserId = null`) oder aus einem manuell
     * gestarteten Admin-Cloud-Backup (`actorUserId = $actor->getId()`).
     */
    public function createScheduledEncryptedBackup(
        string $backupPassword,
        ?int $actorUserId = null,
        ?string $ipAddress = null,
        ?DateTimeImmutable $now = null,
    ): BackupArchiveResult {
        $errors = $this->validateBackupPassword($backupPassword, $backupPassword);
        if ($errors !== []) {
            throw new BackupValidationException($errors);
        }

        return $this->buildEncryptedBackupArchive(
            backupPassword: $backupPassword,
            actorUserId: $actorUserId,
            ipAddress: $ipAddress,
            trigger: $actorUserId === null ? 'cloud_scheduled' : 'cloud_manual',
            now: $now,
        );
    }

    private function buildEncryptedBackupArchive(
        string $backupPassword,
        ?int $actorUserId,
        ?string $ipAddress,
        string $trigger,
        ?DateTimeImmutable $now = null,
    ): BackupArchiveResult {
        $utcNow = ($now ?? new DateTimeImmutable('now', new DateTimeZone('UTC')))
            ->setTimezone(new DateTimeZone('UTC'));
        $createdAtIso = $utcNow->format('Y-m-d\TH:i:s\Z');

        $connection = $this->entityManager->getConnection();
        $tablesPayload = [];
        $tableCounts = [];

        foreach (BackupSchemaDefinition::INSERT_ORDER as $table) {
            if (BackupSchemaDefinition::isEphemeralTable($table)) {
                $tablesPayload[$table] = [];
                $tableCounts[$table] = 0;
                continue;
            }

            $rows = $this->exportTableRows($connection, $table);
            $tablesPayload[$table] = $rows;
            $tableCounts[$table] = count($rows);
        }

        $innerDocument = [
            'schema_version' => BackupSchemaDefinition::CURRENT_SCHEMA_VERSION,
            'exported_at' => $createdAtIso,
            'tables' => $tablesPayload,
        ];

        try {
            $innerJson = json_encode(
                $innerDocument,
                JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_PRESERVE_ZERO_FRACTION,
            );
        } catch (JsonException) {
            throw new BackupException('Backup-Daten konnten nicht als JSON serialisiert werden.');
        }

        $uncompressedBytes = strlen($innerJson);
        if ($uncompressedBytes > BackupSchemaDefinition::MAX_UNCOMPRESSED_BYTES) {
            sodium_memzero($innerJson);
            throw new BackupException('Die Datenbank überschreitet die maximal zulässige unkomprimierte Backup-Größe von 100 MiB.');
        }

        $compression = 'none';
        $payloadBytes = $innerJson;
        if (function_exists('gzencode')) {
            $compressed = gzencode($innerJson, 6);
            if (is_string($compressed)) {
                $compression = 'gzip';
                $payloadBytes = $compressed;
            }
        }

        $salt = random_bytes(SODIUM_CRYPTO_PWHASH_SALTBYTES);
        $saltEncoded = $this->base64UrlEncode($salt);
        $derivedKey = $this->cryptoService->deriveKeyFromPassword(
            $backupPassword,
            $salt,
            $this->kdfOpsLimit,
            $this->kdfMemLimit,
        );

        $kdfMeta = [
            'algorithm' => BackupSchemaDefinition::KDF_ALGORITHM,
            'salt' => $saltEncoded,
            'opslimit' => $this->kdfOpsLimit,
            'memlimit' => $this->kdfMemLimit,
        ];
        $cipherMeta = [
            'algorithm' => BackupSchemaDefinition::CIPHER_ALGORITHM,
            'compression' => $compression,
        ];

        $aad = BackupSchemaDefinition::buildEnvelopeAad(
            magic: BackupSchemaDefinition::MAGIC,
            formatVersion: BackupSchemaDefinition::FORMAT_VERSION,
            appIdentifier: BackupSchemaDefinition::APP_IDENTIFIER,
            schemaVersion: BackupSchemaDefinition::CURRENT_SCHEMA_VERSION,
            createdAt: $createdAtIso,
            kdfMeta: $kdfMeta,
            cipherMeta: $cipherMeta,
            uncompressedBytes: $uncompressedBytes,
        );

        try {
            $encryptedPayload = $this->cryptoService->encryptWithKey($payloadBytes, $derivedKey, $aad);
        } finally {
            sodium_memzero($derivedKey);
            sodium_memzero($innerJson);
            if ($compression === 'gzip') {
                sodium_memzero($payloadBytes);
            }
        }

        $envelope = [
            'magic' => BackupSchemaDefinition::MAGIC,
            'format_version' => BackupSchemaDefinition::FORMAT_VERSION,
            'app' => BackupSchemaDefinition::APP_IDENTIFIER,
            'schema_version' => BackupSchemaDefinition::CURRENT_SCHEMA_VERSION,
            'created_at' => $createdAtIso,
            'kdf' => $kdfMeta,
            'cipher' => $cipherMeta,
            'uncompressed_bytes' => $uncompressedBytes,
            'payload' => $encryptedPayload,
        ];

        try {
            $archiveContent = json_encode($envelope, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        } catch (JsonException) {
            throw new BackupException('Verschlüsselter Backup-Umschlag konnte nicht serialisiert werden.');
        }

        $sizeBytes = strlen($archiveContent);
        if ($sizeBytes > BackupSchemaDefinition::MAX_UPLOAD_BYTES) {
            throw new BackupException('Das erzeugte Backup-Archiv überschreitet das Limit von 50 MiB.');
        }

        $filename = sprintf(
            'heartbeat-backup-%s%s',
            $utcNow->format('Ymd-His\Z'),
            BackupSchemaDefinition::BACKUP_FILE_EXTENSION,
        );

        $this->auditLogger->log(
            eventType: 'backup.exported',
            severity: AuditSeverity::Info,
            actorUserId: $actorUserId,
            ipAddress: $ipAddress,
            targetType: 'backup',
            targetId: BackupSchemaDefinition::CURRENT_SCHEMA_VERSION,
            details: [
                'format' => 'encrypted_hbbak',
                'trigger' => $trigger,
                'size_bytes' => $sizeBytes,
                'uncompressed_bytes' => $uncompressedBytes,
                'compression' => $compression,
                'table_counts' => $tableCounts,
            ],
            occurredAt: $utcNow,
        );

        return new BackupArchiveResult(
            content: $archiveContent,
            filename: $filename,
            contentType: 'application/octet-stream',
            contentDisposition: self::buildContentDispositionHeader($filename),
            sizeBytes: $sizeBytes,
            uncompressedBytes: $uncompressedBytes,
            tableCounts: $tableCounts,
            schemaVersion: BackupSchemaDefinition::CURRENT_SCHEMA_VERSION,
            createdAt: $utcNow,
            encrypted: true,
        );
    }

    /**
     * Erzeugt einen optionalen Pure-PHP-SQL-Export mit expliziter Sicherheitswarnung (ADR-06 / T6.7).
     *
     * Hinweis: Sensible DB-Felder bleiben mit dem aktuellen `APP_MASTER_KEY` verschlüsselt;
     * für einen Host-Umzug mit neuem Master-Key ist das verschlüsselte `.hbbak`-Archiv vorgesehen.
     */
    public function createSqlExport(
        User $actor,
        bool $confirmedWarning,
        string $ipAddress,
        ?DateTimeImmutable $now = null,
    ): BackupArchiveResult {
        $this->authorizationService->assertAdmin($actor, 'backup.export_sql', $ipAddress);

        if (!$confirmedWarning) {
            throw new BackupValidationException([
                'Bitte bestätige den Sicherheitshinweis zum unverschlüsselten SQL-Export.',
            ]);
        }

        $utcNow = ($now ?? new DateTimeImmutable('now', new DateTimeZone('UTC')))
            ->setTimezone(new DateTimeZone('UTC'));
        $createdAtIso = $utcNow->format('Y-m-d\TH:i:s\Z');

        $connection = $this->entityManager->getConnection();
        $lines = [
            '-- ============================================================================',
            '-- Heartbeat Monitoring – Unverschlüsselter Pure-PHP-SQL-Export',
            '-- Erstellt (UTC): ' . $createdAtIso,
            '-- Schema-Version: ' . BackupSchemaDefinition::CURRENT_SCHEMA_VERSION,
            '-- SICHERHEITSHINWEIS:',
            '--   Diese Datei ist NICHT auf Dateiebene verschlüsselt und enthält E-Mails,',
            '--   Standort-/Gerätenamen, Ping-Tokens und Audit-Daten im Klartext.',
            '--   Verschlüsselte Spalten (app_settings, totp_secret_enc, config_enc) bleiben',
            '--   an den aktuellen APP_MASTER_KEY gebunden. Für einen Host-Umzug ohne alten',
            '--   Master-Key bitte das verschlüsselte .hbbak-Komplettarchiv verwenden!',
            '--   Ephemere Tabellen (user_sessions, rate_limits) werden bewusst nicht exportiert.',
            '-- ============================================================================',
            '',
            'SET NAMES utf8mb4;',
            'SET FOREIGN_KEY_CHECKS = 0;',
            '',
        ];

        $tableCounts = [];
        foreach (BackupSchemaDefinition::INSERT_ORDER as $table) {
            if (BackupSchemaDefinition::isEphemeralTable($table)) {
                $tableCounts[$table] = 0;
                $lines[] = sprintf('-- Tabelle `%s` bewusst ausgelassen (ephemerer Laufzeitzustand).', $table);
                $lines[] = '';
                continue;
            }

            $columns = BackupSchemaDefinition::getTableColumns($table);
            $columnNames = array_keys($columns);
            $quotedTable = $connection->quoteIdentifier($table);
            $quotedColumns = array_map(
                static fn (string $col): string => $connection->quoteIdentifier($col),
                $columnNames,
            );

            $orderBy = BackupSchemaDefinition::ORDER_BY_COLUMNS[$table];
            $sql = sprintf(
                'SELECT %s FROM %s ORDER BY %s',
                implode(', ', $quotedColumns),
                $quotedTable,
                $orderBy,
            );

            /** @var list<array<string, mixed>> $rows */
            $rows = $connection->fetchAllAssociative($sql);
            $tableCounts[$table] = count($rows);

            $lines[] = sprintf('-- Tabelle `%s` (%d Zeilen)', $table, count($rows));
            $lines[] = sprintf('DELETE FROM %s;', $quotedTable);

            foreach ($rows as $row) {
                $values = [];
                foreach ($columns as $colName => $colMeta) {
                    $rawValue = $row[$colName] ?? null;
                    if ($table === 'cron_locks' && $colName === 'locked_until') {
                        $rawValue = null;
                    }
                    $values[] = $this->formatSqlLiteral($connection, $rawValue, $colMeta['type']);
                }

                $lines[] = sprintf(
                    'INSERT INTO %s (%s) VALUES (%s);',
                    $quotedTable,
                    implode(', ', $quotedColumns),
                    implode(', ', $values),
                );
            }

            $lines[] = '';
        }

        $lines[] = 'SET FOREIGN_KEY_CHECKS = 1;';
        $lines[] = '';

        $sqlContent = implode("\n", $lines);
        $sizeBytes = strlen($sqlContent);

        $filename = sprintf(
            'heartbeat-export-%s%s',
            $utcNow->format('Ymd-His\Z'),
            BackupSchemaDefinition::SQL_FILE_EXTENSION,
        );

        $this->auditLogger->log(
            eventType: 'backup.sql_exported',
            severity: AuditSeverity::Warning,
            actorUserId: $actor->getId(),
            ipAddress: $ipAddress,
            targetType: 'backup',
            targetId: BackupSchemaDefinition::CURRENT_SCHEMA_VERSION,
            details: [
                'format' => 'unencrypted_sql',
                'size_bytes' => $sizeBytes,
                'table_counts' => $tableCounts,
            ],
            occurredAt: $utcNow,
        );

        return new BackupArchiveResult(
            content: $sqlContent,
            filename: $filename,
            contentType: 'application/sql; charset=UTF-8',
            contentDisposition: self::buildContentDispositionHeader($filename),
            sizeBytes: $sizeBytes,
            uncompressedBytes: $sizeBytes,
            tableCounts: $tableCounts,
            schemaVersion: BackupSchemaDefinition::CURRENT_SCHEMA_VERSION,
            createdAt: $utcNow,
            encrypted: false,
        );
    }

    /**
     * Liefert schreibgeschützte Datenbank- und Backup-Übersichtsdaten für das Admin-UI.
     *
     * @return array{
     *     schema_version: string,
     *     max_upload_mb: int,
     *     max_uncompressed_mb: int,
     *     backup_extension: string,
     *     total_rows: int,
     *     table_counts: array<string, int>,
     *     compression_available: bool
     * }
     */
    public function getOverviewStats(User $actor, string $ipAddress): array
    {
        $this->authorizationService->assertAdmin($actor, 'backup.view', $ipAddress);

        $connection = $this->entityManager->getConnection();
        $counts = [];
        $total = 0;

        foreach (BackupSchemaDefinition::INSERT_ORDER as $table) {
            if (BackupSchemaDefinition::isEphemeralTable($table)) {
                continue;
            }

            try {
                $quotedTable = $connection->quoteIdentifier($table);
                $count = (int) $connection->fetchOne('SELECT COUNT(*) FROM ' . $quotedTable);
            } catch (Throwable) {
                $count = 0;
            }

            $counts[$table] = $count;
            $total += $count;
        }

        return [
            'schema_version' => BackupSchemaDefinition::CURRENT_SCHEMA_VERSION,
            'max_upload_mb' => intdiv(BackupSchemaDefinition::MAX_UPLOAD_BYTES, 1_048_576),
            'max_uncompressed_mb' => intdiv(BackupSchemaDefinition::MAX_UNCOMPRESSED_BYTES, 1_048_576),
            'backup_extension' => BackupSchemaDefinition::BACKUP_FILE_EXTENSION,
            'total_rows' => $total,
            'table_counts' => $counts,
            'compression_available' => function_exists('gzencode'),
        ];
    }

    /**
     * Erzeugt einen streng RFC-6266-konformen `Content-Disposition`-Header (ASVS V5.4.1 / V5.4.2).
     */
    public static function buildContentDispositionHeader(string $filename): string
    {
        $sanitized = preg_replace('/[^A-Za-z0-9._-]/', '_', basename($filename));
        $safeFilename = is_string($sanitized) && $sanitized !== '' ? $sanitized : 'backup.hbbak';

        return sprintf(
            'attachment; filename="%s"; filename*=UTF-8\'\'%s',
            $safeFilename,
            rawurlencode($safeFilename),
        );
    }

    /**
     * @return list<string>
     */
    private function validateBackupPassword(string $password, string $confirm): array
    {
        $errors = [];

        if (str_contains($password, "\x00")) {
            $errors[] = 'Das Backup-Passwort darf keine Nullbytes enthalten.';
        }

        $length = mb_strlen($password, 'UTF-8');
        if ($length < BackupSchemaDefinition::MIN_PASSWORD_LENGTH) {
            $errors[] = sprintf(
                'Das Backup-Passwort muss mindestens %d Zeichen lang sein.',
                BackupSchemaDefinition::MIN_PASSWORD_LENGTH,
            );
        } elseif ($length > BackupSchemaDefinition::MAX_PASSWORD_LENGTH) {
            $errors[] = sprintf(
                'Das Backup-Passwort darf maximal %d Zeichen lang sein.',
                BackupSchemaDefinition::MAX_PASSWORD_LENGTH,
            );
        }

        if ($password !== $confirm) {
            $errors[] = 'Backup-Passwort und Bestätigung stimmen nicht überein.';
        }

        return $errors;
    }

    /**
     * Exportiert eine einzelne Tabelle mit entschlüsselten Geheimnissen für das portable Archiv.
     *
     * @return list<array<string, mixed>>
     */
    private function exportTableRows(Connection $connection, string $table): array
    {
        $columns = BackupSchemaDefinition::getTableColumns($table);
        $quotedTable = $connection->quoteIdentifier($table);
        $quotedColumns = array_map(
            static fn (string $col): string => $connection->quoteIdentifier($col),
            array_keys($columns),
        );
        $orderBy = BackupSchemaDefinition::ORDER_BY_COLUMNS[$table];

        $sql = sprintf(
            'SELECT %s FROM %s ORDER BY %s',
            implode(', ', $quotedColumns),
            $quotedTable,
            $orderBy,
        );

        /** @var list<array<string, mixed>> $rawRows */
        $rawRows = $connection->fetchAllAssociative($sql);
        $exported = [];

        foreach ($rawRows as $rawRow) {
            $normalized = [];
            foreach ($columns as $colName => $colMeta) {
                $normalized[$colName] = $this->normalizeExportValue($rawRow[$colName] ?? null, $colMeta['type']);
            }

            if ($table === 'app_settings') {
                $key = is_string($normalized['setting_key']) ? $normalized['setting_key'] : '';
                $isEncrypted = $normalized['is_encrypted'] === true;
                $rawVal = $normalized['setting_value'];
                if ($isEncrypted && is_string($rawVal) && $rawVal !== '') {
                    $normalized['setting_value'] = $this->cryptoService->decrypt($rawVal, 'app_settings:' . $key);
                }
            } elseif ($table === 'users') {
                $userId = is_int($normalized['id']) ? $normalized['id'] : 0;
                $encTotp = $normalized['totp_secret_enc'];
                unset($normalized['totp_secret_enc']);
                if (is_string($encTotp) && $encTotp !== '') {
                    $normalized['totp_secret_plain'] = $this->cryptoService->decrypt(
                        $encTotp,
                        'users:totp:' . (string) $userId,
                    );
                } else {
                    $normalized['totp_secret_plain'] = null;
                }
            } elseif ($table === 'notification_channels') {
                $userId = is_int($normalized['user_id']) ? $normalized['user_id'] : 0;
                $typeRaw = is_string($normalized['type']) ? $normalized['type'] : '';
                $channelType = NotificationChannelType::tryFrom($typeRaw);
                if ($channelType === null) {
                    throw new BackupException('Unbekannter Alarmkanaltyp in notification_channels: ' . $typeRaw);
                }

                $encConfig = $normalized['config_enc'];
                unset($normalized['config_enc']);
                if (!is_string($encConfig) || $encConfig === '') {
                    throw new BackupException('Fehlende verschlüsselte Konfiguration in notification_channels.');
                }

                $aad = sprintf('notification_channels:user:%d:type:%s', $userId, $channelType->value);
                $normalized['config_plain'] = $this->cryptoService->decrypt($encConfig, $aad);
            } elseif ($table === 'cloud_backup_targets') {
                $providerRaw = is_string($normalized['provider']) ? $normalized['provider'] : '';
                $provider = CloudBackupProvider::tryFrom($providerRaw);
                if ($provider === null) {
                    throw new BackupException('Unbekannter Cloud-Backup-Provider in cloud_backup_targets: ' . $providerRaw);
                }

                $encConfig = $normalized['config_enc'];
                unset($normalized['config_enc']);
                if (!is_string($encConfig) || $encConfig === '') {
                    throw new BackupException('Fehlende verschlüsselte Konfiguration in cloud_backup_targets.');
                }

                $aad = CloudBackupTarget::buildConfigAad($provider);
                $normalized['config_plain'] = $this->cryptoService->decrypt($encConfig, $aad);
            } elseif ($table === 'cron_locks') {
                // Niemals einen aktiven Lock vom Quell-Host in ein Backup übernehmen.
                $normalized['locked_until'] = null;
            }

            $exported[] = $normalized;
        }

        return $exported;
    }

    private function normalizeExportValue(mixed $value, string $type): int|float|bool|string|null
    {
        if ($value === null) {
            return null;
        }

        return match ($type) {
            BackupSchemaDefinition::COL_INT => is_int($value) ? $value : (is_numeric($value) ? (int) $value : 0),
            BackupSchemaDefinition::COL_FLOAT => is_float($value) ? $value : (is_numeric($value) ? (float) $value : 0.0),
            BackupSchemaDefinition::COL_BOOL => is_bool($value)
                ? $value
                : in_array(strtolower((string) (is_scalar($value) ? $value : '0')), ['1', 'true', 'yes', 'on'], true),
            BackupSchemaDefinition::COL_STRING,
            BackupSchemaDefinition::COL_DATETIME => is_scalar($value) ? (string) $value : '',
            default => is_scalar($value) ? (string) $value : null,
        };
    }

    private function formatSqlLiteral(Connection $connection, mixed $value, string $type): string
    {
        if ($value === null) {
            return 'NULL';
        }

        return match ($type) {
            BackupSchemaDefinition::COL_INT => (string) (is_numeric($value) ? (int) $value : 0),
            BackupSchemaDefinition::COL_FLOAT => is_numeric($value) ? (string) (float) $value : 'NULL',
            BackupSchemaDefinition::COL_BOOL => (is_bool($value)
                ? $value
                : in_array(strtolower((string) (is_scalar($value) ? $value : '0')), ['1', 'true'], true)) ? '1' : '0',
            default => $connection->quote(is_scalar($value) ? (string) $value : ''),
        };
    }

    private function base64UrlEncode(string $binary): string
    {
        return rtrim(strtr(base64_encode($binary), '+/', '-_'), '=');
    }
}
